#!/usr/bin/env python3
"""Network sensor collector: Suricata EVE JSON -> SENTINEL (Network Security domain).

Reads /var/log/suricata/eve.json (readable by the adm group after tools/ops/suricata_setup.sh) and sends,
through signed ingestion (same signing and retry rules as the other collectors):

  ids_alert        a Suricata signature matched (Emerging Threats Open): signature, category, severity,
                   MITRE technique from the rule metadata, both ends of the connection
  port_scan        one SUMMARY per scanning source: many short probes to different ports or hosts within
                   a minute (like Zeek's scan detector) - single probes are never sent one by one
  dns_query        a DNS lookup (domain checked against threat intelligence)
  http_request     a web request: method, full URL, user agent, status
  tls_connection   an encrypted connection: the site name (SNI) and TLS version
  admin_connection a real connection between two internal machines on an admin service (SSH, SMB, RDP,
                   WinRM, RPC, VNC): sent at the first sight of the session (app layer) or its flow, at most once
                   per source/destination/port every ADMIN_REPEAT seconds (lateral movement is judged in SENTINEL)
  beacon_suspected one SUMMARY when an internal machine connects to the same outside address and port at
                   regular intervals (malware "calling home"); NTP, DNS and the SENTINEL entrance are excluded

Not sent: flow records (only summarised into port_scan), file info, stats, and HTTP/TLS/DNS/flow records of
the collectors' own uploads to the SENTINEL ingestion entrance (--ignore ip:port), which would otherwise add one
record per uploaded event. IDS alerts are always sent, including alerts on that entrance.

  backend/.venv/bin/python tools/collector/suricata_collector.py --tenant tenant_default --key-id wlk_... \\
      --private-key-file ~/.config/sentinel-ai/suricata-collector.key --ignore 192.168.159.142:8443 --follow
Testing: --input-file eve.json (reads that file once; no cursor).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from auditd_collector import lines_since, read_state, write_state  # same cursor + rotation handling
from ssh_collector import Sender  # shared signing + retry logic

LOG = "/var/log/suricata/eve.json"
MAX_TEXT = 2000
SCAN_WINDOW = 60            # seconds of probes considered together
SCAN_PORTS = 15             # distinct destination ports from one source within the window
SCAN_HOSTS = 10             # or distinct internal destination hosts (a sweep)
SCAN_REPEAT = 300           # at most one summary per source per this many seconds
ADMIN_PORTS = {22: "SSH", 135: "RPC", 139: "NetBIOS/SMB", 445: "SMB", 3389: "RDP", 5985: "WinRM", 5986: "WinRM (TLS)",
               5900: "VNC"}
ADMIN_REPEAT = 600          # seconds between admin_connection events for the same source/destination/port
BEACON_MIN = 6              # connections needed before judging regularity
BEACON_JITTER = 0.2         # coefficient of variation of the intervals at or below this is "regular"
BEACON_INTERVAL = (10, 3600)  # mean interval in seconds considered (10 s to 1 h)
BEACON_REPEAT = 3600        # at most one beacon summary per pair per hour
BEACON_SKIP_PORTS = {53, 123, 137, 138, 1900, 5353, 5355}
# Suricata severity 1 is the most severe. Source severities stay at medium or below: the SENTINEL rules
# decide the alert severity (a "high" source severity would also raise the generic high-severity alert).
SOURCE_SEVERITY = {1: "medium", 2: "low", 3: "low", 4: "info"}


def _clean(text, limit=MAX_TEXT):
    text = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return text[:limit]


def _when(text):
    """Suricata '2026-12-16T13:18:19.788294+0000' -> ('2026-12-16T13:18:19.788Z', epoch seconds)."""
    try:
        moment = datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f%z")
    except (TypeError, ValueError):
        return None, None
    utc = moment.astimezone().utctimetuple()
    return (time.strftime("%Y-%m-%dT%H:%M:%S", utc) + f".{moment.microsecond // 1000:03d}Z", moment.timestamp())


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


_INTERNAL = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                      "fc00::/7", "fe80::/10"))


def _internal(value):
    """Organisation-internal (RFC 1918 / IPv6 local) - not documentation or other special ranges."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in _INTERNAL)


def _host(sensor):
    return sensor or socket.gethostname()[:253]


def _body(record, payload, sensor, key):
    when, _ = _when(record.get("timestamp"))
    fields = {k: (_clean(v, 1024) if isinstance(v, str) else v) for k, v in payload.pop("fields").items()
              if v not in (None, "", [], {})}
    fields["observer.name"] = _host(sensor)
    fields["observer.type"] = "network sensor (Suricata)"
    payload["summary"] = _clean(payload["summary"], 512)
    payload["source_fields"] = fields
    return {"schema_version": "1.0.0", "idempotency_key": f"suricata-{_host(sensor)}-{key}"[:128],
            "source_event_id": str(key)[:128], "event_time": when, "time_quality": "source" if when else "unknown",
            "source_payload": payload}


def _ends(record):
    return {"source.ip": _ip(record.get("src_ip")), "source.port": record.get("src_port"),
            "destination.ip": _ip(record.get("dest_ip")), "destination.port": record.get("dest_port"),
            "network.transport": (record.get("proto") or "").lower() or None,
            "network.protocol": record.get("app_proto"), "network.community_id": record.get("community_id"),
            "suricata.flow_id": record.get("flow_id")}


def _endpoint(ip, port):
    return f"{ip}:{port}" if port is not None else str(ip)


def _first(metadata, name):
    values = metadata.get(name) if isinstance(metadata, dict) else None
    return values[0] if isinstance(values, list) and values else None


def _alert(record, sensor):
    alert = record.get("alert") or {}
    severity = alert.get("severity") if isinstance(alert.get("severity"), int) else 3
    metadata = alert.get("metadata") or {}
    technique = _first(metadata, "mitre_technique_id")
    signature = alert.get("signature") or "unknown signature"
    src, dst = _endpoint(record.get("src_ip"), record.get("src_port")), _endpoint(record.get("dest_ip"), record.get("dest_port"))
    blocked = alert.get("action") == "blocked"
    payload = {
        "category": "network", "activity": "ids_alert", "outcome": "failure" if blocked else "success",
        "severity": SOURCE_SEVERITY.get(severity, "low"),
        "summary": f"IDS: {signature} ({src} -> {dst})",
        "fields": {**_ends(record), "ids.signature": signature, "ids.signature_id": alert.get("signature_id"),
                   "ids.rule_revision": alert.get("rev"), "ids.category": alert.get("category"),
                   "ids.severity": severity, "ids.action": alert.get("action"),
                   "ids.mitre_technique": technique, "ids.mitre_technique_name": _first(metadata, "mitre_technique_name"),
                   "ids.mitre_tactic": _first(metadata, "mitre_tactic_name"),
                   "ids.signature_severity": _first(metadata, "signature_severity"),
                   "url.domain": (record.get("http") or {}).get("hostname"),
                   "user_agent.original": (record.get("http") or {}).get("http_user_agent"),
                   "dns.question.name": (record.get("dns") or {}).get("rrname")
                   or (((record.get("dns") or {}).get("queries") or [{}])[0] or {}).get("rrname"),
                   "tls.sni": (record.get("tls") or {}).get("sni")},
    }
    key = f"alert-{record.get('flow_id')}-{alert.get('signature_id')}-{record.get('tx_id', '')}-{record.get('timestamp')}"
    return _body(record, payload, sensor, key)


def _dns(record, sensor):
    dns = record.get("dns") or {}
    if dns.get("type") not in ("query", "request"):  # Suricata 7: query; 8: request (answers are not sent)
        return None
    query = (dns.get("queries") or [{}])[0] if isinstance(dns.get("queries"), list) else {}  # Suricata 8 (DNS v3)
    name = (dns.get("rrname") or query.get("rrname") or "").rstrip(".").lower()
    if not name:
        return None
    dns = {**dns, "rrtype": dns.get("rrtype") or query.get("rrtype")}
    payload = {"category": "network", "activity": "dns_query", "outcome": "success", "severity": "info",
               "summary": f"{record.get('src_ip')} looked up {name} ({dns.get('rrtype') or '?'})",
               "fields": {**_ends(record), "dns.question.name": name, "dns.question.type": dns.get("rrtype")}}
    return _body(record, payload, sensor, f"dns-{record.get('flow_id')}-{dns.get('id')}-{dns.get('tx_id', '')}-{record.get('timestamp')}")


def _http(record, sensor):
    http = record.get("http") or {}
    host = http.get("hostname") or record.get("dest_ip")
    port = http.get("http_port") or record.get("dest_port")
    path = http.get("url") or "/"
    default = port in (80, None)
    url = f"http://{host}{'' if default else ':' + str(port)}{path}"
    payload = {"category": "network", "activity": "http_request",
               "outcome": "failure" if isinstance(http.get("status"), int) and http["status"] >= 400 else "success",
               "severity": "info",
               "summary": f"{record.get('src_ip')} {http.get('http_method') or 'GET'} {_clean(url, 300)} -> {http.get('status', '?')}",
               "fields": {**_ends(record), "url.full": url, "url.domain": host, "http.request.method": http.get("http_method"),
                          "http.response.status_code": http.get("status"), "user_agent.original": http.get("http_user_agent"),
                          "http.response.mime_type": http.get("http_content_type")}}
    return _body(record, payload, sensor, f"http-{record.get('flow_id')}-{record.get('tx_id', '')}-{record.get('timestamp')}")


def _tls(record, sensor):
    tls = record.get("tls") or {}
    sni = (tls.get("sni") or "").lower() or None
    target = sni or record.get("dest_ip")
    payload = {"category": "network", "activity": "tls_connection", "outcome": "success", "severity": "info",
               "summary": f"{record.get('src_ip')} opened an encrypted connection to {target}:{record.get('dest_port')} ({tls.get('version') or 'TLS'})",
               "fields": {**_ends(record), "tls.sni": sni, "destination.domain": sni, "tls.version": tls.get("version"),
                          "tls.server.subject": tls.get("subject"), "tls.server.issuer": tls.get("issuerdn"),
                          "tls.ja3": (tls.get("ja3") or {}).get("hash") if isinstance(tls.get("ja3"), dict) else None}}
    return _body(record, payload, sensor, f"tls-{record.get('flow_id')}-{record.get('timestamp')}")


class ScanDetector:
    """Summarises short connection attempts per source into one port_scan event (sensor-side, like Zeek).

    A source becomes a scanner when it probes SCAN_PORTS ports or SCAN_HOSTS internal hosts within SCAN_WINDOW
    seconds. The summary is sent once the scan goes quiet (QUIET seconds without probes), so it reports the
    real totals; at most one summary per source per SCAN_REPEAT seconds.
    """

    QUIET = 10

    def __init__(self, window=SCAN_WINDOW, ports=SCAN_PORTS, hosts=SCAN_HOSTS, repeat=SCAN_REPEAT):
        self.window, self.ports, self.hosts, self.repeat = window, ports, hosts, repeat
        self.recent = {}       # source -> probes in the sliding window: (epoch, dest_ip, dest_port, answered)
        self.active = {}       # source -> {"probes": [...], "record": last flow record} for an ongoing scan
        self.reported = {}     # source -> epoch of the last summary

    @staticmethod
    def is_probe(record):
        flow = record.get("flow") or {}
        proto = (record.get("proto") or "").upper()
        if proto == "TCP":
            return (flow.get("pkts_toserver") or 0) <= 3 and (flow.get("bytes_toserver") or 0) <= 400
        if proto == "UDP":  # unanswered DNS, NTP, NetBIOS, SSDP, mDNS and LLMNR are everyday noise, not probes
            return ((flow.get("pkts_toclient") or 0) == 0 and (flow.get("pkts_toserver") or 0) <= 2
                    and record.get("dest_port") not in (53, 123, 137, 138, 1900, 5353, 5355))
        return False

    def feed(self, record, sensor):
        """Add one flow record; returns summaries of scans that have gone quiet (possibly for other sources)."""
        if record.get("event_type") != "flow" or not self.is_probe(record):
            return []
        source, dest = _ip(record.get("src_ip")), _ip(record.get("dest_ip"))
        _, moment = _when((record.get("flow") or {}).get("end") or record.get("timestamp"))
        if not source or not dest or moment is None:
            return []
        tcp = record.get("tcp") or {}
        answered = bool(tcp.get("syn") and tcp.get("ack")) and "s" in str(tcp.get("tcp_flags_tc", "")).lower() \
            if "tcp_flags_tc" in tcp else False
        probe = (moment, dest, record.get("dest_port"), answered)
        done = self.flush(moment, sensor)
        if source in self.active:
            self.active[source]["probes"].append(probe)
            self.active[source]["record"] = record
            del self.active[source]["probes"][:-20000]
            return done
        window = [p for p in self.recent.get(source, []) if moment - p[0] <= self.window] + [probe]
        self.recent[source] = window[-5000:]
        ports = {(d, port) for _, d, port, _ in window}
        hosts = {d for _, d, _, _ in window if _internal(d)}
        if (len(ports) >= self.ports or len(hosts) >= self.hosts) and moment - self.reported.get(source, -1e18) >= self.repeat:
            self.active[source] = {"probes": list(window), "record": record}
            self.recent.pop(source, None)
        return done

    def flush(self, now=None, sensor=None):
        """Summaries of active scans quiet for QUIET seconds (all of them when now is None)."""
        done = []
        for source, scan in list(self.active.items()):
            last = scan["probes"][-1][0]
            if now is None or now - last >= self.QUIET:
                del self.active[source]
                self.reported[source] = last
                done.append(self._summary(source, scan, sensor))
        return done

    def _summary(self, source, scan, sensor):
        probes, record = scan["probes"], scan["record"]
        ports = {(d, port) for _, d, port, _ in probes}
        targets = sorted({d for _, d, _, _ in probes})
        internal = {d for d in targets if _internal(d)}
        port_list = sorted({port for _, _, port, _ in probes if isinstance(port, int)})
        open_ports = sorted({port for _, _, port, ok in probes if ok and isinstance(port, int)})
        duration = int(probes[-1][0] - probes[0][0]) + 1
        kind = "host sweep" if len(internal) >= self.hosts else "port scan"
        payload = {
            "category": "network", "activity": "port_scan", "outcome": "success", "severity": "low",
            "summary": f"{kind.capitalize()} from {source}: {len(ports)} ports on {len(targets)} host(s) in {duration}s"
                       f"{'; answered: ' + ', '.join(map(str, open_ports[:10])) if open_ports else ''}",
            "fields": {"source.ip": source, "destination.ip": targets[0] if len(targets) == 1 else None,
                       "network.transport": (record.get("proto") or "").lower(),
                       "scan.kind": kind, "scan.ports_probed": len(ports), "scan.hosts_probed": len(targets),
                       "scan.target_hosts": ", ".join(targets[:20]), "scan.sample_ports": ", ".join(map(str, port_list[:30])),
                       "scan.answered_ports": ", ".join(map(str, open_ports[:30])), "scan.duration_seconds": duration},
        }
        end = (record.get("flow") or {}).get("end") or record.get("timestamp")
        return _body({**record, "timestamp": end}, payload, sensor, f"scan-{source}-{int(probes[0][0])}")


class AdminConnections:
    """First sight of a session between two internal machines on an admin port, throttled per pair."""

    APP_LAYER = {"ssh", "smb", "rdp", "dcerpc"}

    def __init__(self, repeat=ADMIN_REPEAT):
        self.repeat, self.last = repeat, {}

    @staticmethod
    def _established(record):
        flow = record.get("flow") or {}
        return ((record.get("proto") or "").upper() == "TCP" and (flow.get("pkts_toserver") or 0) > 3
                and (flow.get("pkts_toclient") or 0) >= 2 and (flow.get("bytes_toclient") or 0) > 0)

    def feed(self, record, sensor):
        kind = record.get("event_type")
        if kind not in self.APP_LAYER and not (kind == "flow" and self._established(record)):
            return []
        source, dest, port = _ip(record.get("src_ip")), _ip(record.get("dest_ip")), record.get("dest_port")
        if port not in ADMIN_PORTS or not source or not dest or source == dest or not (_internal(source) and _internal(dest)):
            return []
        _, moment = _when(record.get("timestamp"))
        if moment is None:
            return []
        key = (source, dest, port)
        if moment - self.last.get(key, -1e18) < self.repeat:
            return []
        self.last[key] = moment
        if len(self.last) > 20000:
            for old in sorted(self.last, key=self.last.get)[:5000]:
                del self.last[old]
        service = ADMIN_PORTS[port]
        software = ((record.get("ssh") or {}).get("client") or {}).get("software_version") if kind == "ssh" else None
        payload = {"category": "network", "activity": "admin_connection", "outcome": "success", "severity": "info",
                   "summary": f"{source} connected to {service} on {dest}:{port}" + (f" ({software})" if software else ""),
                   "fields": {**_ends(record), "network.service": service, "network.direction": "internal",
                              "ssh.client.software": software}}
        return [_body(record, payload, sensor, f"admin-{source}-{dest}-{port}-{int(moment)}")]


class BeaconDetector:
    """Regular connections from an internal machine to one outside address and port (malware calling home)."""

    def __init__(self, minimum=BEACON_MIN, jitter=BEACON_JITTER, interval=BEACON_INTERVAL, repeat=BEACON_REPEAT):
        self.minimum, self.jitter, self.interval, self.repeat = minimum, jitter, interval, repeat
        self.starts, self.reported, self.names = {}, {}, {}

    def note_name(self, record):
        """Remember the server name of TLS/HTTP sessions so a beacon summary can name the destination."""
        name = (record.get("tls") or {}).get("sni") or (record.get("http") or {}).get("hostname")
        dest = _ip(record.get("dest_ip"))
        if name and dest:
            self.names[(dest, record.get("dest_port"))] = str(name).lower()
            if len(self.names) > 20000:
                self.names.pop(next(iter(self.names)))

    def feed(self, record, sensor):
        if record.get("event_type") != "flow":
            return []
        source, dest, port = _ip(record.get("src_ip")), _ip(record.get("dest_ip")), record.get("dest_port")
        if not source or not dest or not _internal(source) or _internal(dest) or port in BEACON_SKIP_PORTS:
            return []
        _, start = _when((record.get("flow") or {}).get("start") or record.get("timestamp"))
        if start is None:
            return []
        key = (source, dest, port)
        starts = [t for t in self.starts.get(key, []) if start - t <= self.interval[1] * (self.minimum + 4)]
        if starts and abs(start - starts[-1]) < 1:
            return []  # same moment (parallel connections): one check-in
        starts = (starts + [start])[-30:]
        self.starts[key] = starts
        if len(self.starts) > 50000:
            self.starts.pop(next(iter(self.starts)))
        if len(starts) < self.minimum or start - self.reported.get(key, -1e18) < self.repeat:
            return []
        gaps = [b - a for a, b in zip(starts, starts[1:])][-(self.minimum + 4):]
        mean = sum(gaps) / len(gaps)
        if not self.interval[0] <= mean <= self.interval[1]:
            return []
        spread = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5 / mean
        if spread > self.jitter:
            return []
        self.reported[key] = start
        name = self.names.get((dest, port))
        target = f"{name} ({dest})" if name else dest
        payload = {"category": "network", "activity": "beacon_suspected", "outcome": "success", "severity": "low",
                   "summary": f"{source} connects to {target}:{port} every {mean:.0f}s (±{spread * 100:.0f}%, "
                              f"{len(gaps) + 1} times) - possible beaconing",
                   "fields": {**_ends(record), "destination.domain": name, "beacon.interval_seconds": round(mean, 1),
                              "beacon.jitter_percent": round(spread * 100, 1), "beacon.connections": len(gaps) + 1}}
        return [_body(record, payload, sensor, f"beacon-{source}-{dest}-{port}-{int(start)}")]


HANDLERS = {"alert": _alert, "dns": _dns, "http": _http, "tls": _tls}


def parse_ignore(values):
    pairs = set()
    for value in values or []:
        match = re.fullmatch(r"\[?([0-9A-Fa-f:.]+)\]?:(\d{1,5})", value.strip())
        if not match or not _ip(match[1]):
            raise SystemExit(f"--ignore must be ip:port, got {value!r}")
        pairs.add((_ip(match[1]), int(match[2])))
    return pairs


class Detectors:
    """Sensor-side summaries: port scans, admin connections between internal machines, beaconing."""

    def __init__(self):
        self.scans, self.admin, self.beacons = ScanDetector(), AdminConnections(), BeaconDetector()

    def flush(self, now=None, sensor=None):
        return self.scans.flush(now, sensor)


def build_events(record, sensor, detectors, ignore=frozenset()):
    """Submissions for one EVE record (usually 0 or 1; summaries when a scan or beacon is recognised)."""
    kind = record.get("event_type")
    if kind != "alert" and (_ip(record.get("dest_ip")), record.get("dest_port")) in ignore:
        return []  # a collector's own upload to the SENTINEL entrance
    out = detectors.admin.feed(record, sensor)
    if kind in ("tls", "http"):
        detectors.beacons.note_name(record)
    if kind == "flow":
        return out + detectors.scans.feed(record, sensor) + detectors.beacons.feed(record, sensor)
    handler = HANDLERS.get(kind)
    body = handler(record, sensor) if handler else None
    return out + ([body] if body else [])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default="http://127.0.0.1:8000")
    p.add_argument("--tenant", required=True)
    p.add_argument("--key-id", required=True)
    p.add_argument("--private-key-file", required=True)
    p.add_argument("--log", default=LOG)
    p.add_argument("--sensor", default=socket.gethostname()[:253], help="name of this sensor (observer.name)")
    p.add_argument("--ignore", action="append", default=[], help="ip:port of the SENTINEL ingestion entrance (repeatable)")
    p.add_argument("--state-file", default=os.path.expanduser("~/.local/state/sentinel-ai/suricata-collector.json"))
    p.add_argument("--follow", action="store_true")
    p.add_argument("--start-at-end", action="store_true", help="first run: skip existing history")
    p.add_argument("--input-file", help="read this EVE file once (testing)")
    args = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", args.tenant):
        raise SystemExit("invalid --tenant")
    ignore = parse_ignore(args.ignore)
    sender = Sender(args.api, args.tenant, args.key_id, os.path.expanduser(args.private_key_file))
    scans = Detectors()
    counts = {"accepted": 0, "duplicate": 0, "rejected": 0, "skipped": 0}

    def send(bodies):
        for body in bodies:
            outcome, detail = sender.send(body)
            counts[outcome] += 1
            print(f"{outcome:9} {body['source_payload']['summary']}" + (f"  [{detail}]" if outcome == "rejected" else ""),
                  flush=True)
            if outcome == "rejected" and detail.startswith("gave up"):
                raise SystemExit("API unavailable; stopping without advancing the cursor so nothing is lost.")

    def handle(lines, final=False):
        for line in lines:
            try:
                record = json.loads(line)
            except ValueError:
                counts["skipped"] += 1
                continue
            bodies = build_events(record, args.sensor, scans, ignore) if isinstance(record, dict) else []
            if not bodies:
                counts["skipped"] += 1
            send(bodies)
        # scans that went quiet: by the clock in follow mode, all of them at the end of an input file
        send(scans.flush(None if final else time.time(), args.sensor))

    print(f"Suricata collector started (tenant {args.tenant}, sensor {args.sensor})", flush=True)
    try:
        if args.input_file:
            with open(args.input_file, encoding="utf-8", errors="replace") as fh:
                handle(fh, final=True)
            return
        state = read_state(args.state_file)
        if not state and args.start_at_end:
            info = os.stat(args.log)
            state = {"inode": info.st_ino, "offset": info.st_size}
        while True:
            try:
                lines, new_state = lines_since(args.log, state)
            except PermissionError:
                raise SystemExit(f"cannot read {args.log}: run tools/ops/suricata_setup.sh (read access for the adm group)")
            handle(lines)
            state = new_state
            write_state(args.state_file, state)
            if not args.follow:
                break
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        print("Totals: " + ", ".join(f"{name}={value}" for name, value in counts.items()), flush=True)


if __name__ == "__main__":
    main()
