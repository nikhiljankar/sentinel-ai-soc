#!/usr/bin/env python3
"""Windows endpoint collector: Security log, Sysmon and System events (H3.2).

Reads the event logs with the built-in wevtutil tool (no extra Windows packages), normalizes the
events an analyst needs and sends them through signed ingestion (same signing and retry rules as
the Linux collectors). Needs only Python 3 and the "cryptography" package.

Events sent:
  logon (success/failure)        4624/4625: user, logon type (keyboard, network, Remote Desktop ...),
                                 source IP and workstation, failure reason
  explicit_credentials           4648: a program used another account's password (runas, lateral movement)
  account_created/deleted/...    4720/4726/4722/4724, account_locked 4740
  privileged_role_granted        4728/4732/4756 into Administrators, Domain Admins, Remote Desktop Users ...
  group_member_added             the same events for other groups
  audit_log_cleared              1102 (Security) and 104 (System)
  service_installed              7045, scheduled_task_created 4698
  process_started                Sysmon 1 (with hashes) or 4688: command line, parent, user, integrity
  connection_started             Sysmon 3: program, destination IP/port/host name (not the collector's own uploads)
  malware_detected / _action_taken  Microsoft Defender 1116/1117: threat, file or command line, user, action

A cursor per log (last record number) in a private state file survives restarts; the API also
de-duplicates by host + log + record number.

  py tools\\collector\\windows_collector.py --api https://<sentinel>:8443 --ca-file ca.pem ^
     --tenant tenant_default --key-id wlk_... --private-key-file C:\\ProgramData\\SentinelAI\\windows-collector.key --follow
Testing: --input-file events.xml (wevtutil /f:xml output; reads once, no cursor).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ssh_collector import Sender  # shared signing + retry logic

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
CHANNELS = ("Security", "Microsoft-Windows-Sysmon/Operational", "System", DEFENDER)
SHORT = {"Security": "security", "Microsoft-Windows-Sysmon/Operational": "sysmon", "System": "system", DEFENDER: "defender"}
SECURITY_IDS = (4624, 4625, 4648, 4688, 4698, 4720, 4722, 4724, 4726, 4728, 4732, 4740, 4756, 1102)
QUERIES = {
    "Security": "*[System[(" + " or ".join(f"EventID={i}" for i in SECURITY_IDS) + ")]]",
    "Microsoft-Windows-Sysmon/Operational": "*[System[(EventID=1 or EventID=3)]]",
    "System": "*[System[(EventID=104 or EventID=7045)]]",
    DEFENDER: "*[System[(EventID=1116 or EventID=1117)]]",
}
# (ip, port) of the SENTINEL ingestion endpoint: the collector's own connections there are not reported,
# otherwise every event sent would create a Sysmon network event to send (a feedback loop).
SELF_ENDPOINTS = set()
SELF_PROGRAMS = ("python.exe", "pythonw.exe")
MAX_TEXT = 2000
BATCH = 200

LOGON_TYPES = {
    "2": "interactive (keyboard)", "3": "network (file share, remote tool)", "4": "batch (scheduled task)",
    "5": "service", "7": "unlock", "8": "network, clear-text password", "9": "new credentials (runas /netonly)",
    "10": "remote desktop (RDP)", "11": "cached credentials", "12": "cached remote interactive",
    "13": "cached unlock",
}
FAILURE_REASONS = {
    "0xc000006a": "wrong password", "0xc0000064": "account does not exist", "0xc0000234": "account locked out",
    "0xc0000072": "account disabled", "0xc000006f": "outside allowed hours", "0xc0000070": "workstation not allowed",
    "0xc0000071": "password expired", "0xc0000193": "account expired", "0xc000015b": "logon type not allowed",
    "0xc0000224": "password must be changed", "0xc000006d": "bad user name or password",
    "0xc0000133": "clock out of sync with domain controller", "0xc0000413": "authentication firewall",
}
PRIVILEGED_GROUPS = {
    "administrators", "domain admins", "enterprise admins", "schema admins", "backup operators",
    "remote desktop users", "account operators", "server operators", "dnsadmins", "hyper-v administrators",
    "remote management users", "print operators", "group policy creator owners",
}
SERVICE_SIDS = {"S-1-5-18", "S-1-5-19", "S-1-5-20"}  # SYSTEM, LOCAL SERVICE, NETWORK SERVICE
INTEGRITY = {"S-1-16-4096": "low", "S-1-16-8192": "medium", "S-1-16-12288": "high", "S-1-16-16384": "system"}


# Source severities stay at medium or below: the detection rules decide alert severity, and a "high"
# source severity would also raise the generic "Source reported high severity" alert as a duplicate.
def _clean(text, limit=MAX_TEXT):
    text = "".join(ch if ch.isprintable() or ch in "\t" else " " for ch in str(text))
    return text[:limit]


def _blank(value):
    return value in (None, "", "-", "%%1793", "NULL SID")


def parse_xml(text):
    """[(system dict, data dict)] for wevtutil /f:xml output (several <Event> elements, no root)."""
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("refusing XML with a document type declaration")
    root = ET.fromstring("<Events>" + text + "</Events>")
    events = []
    for event in root:
        system = event.find(NS + "System")
        if system is None:
            continue
        provider = system.find(NS + "Provider")
        time_created = system.find(NS + "TimeCreated")
        info = {
            "event_id": int((system.findtext(NS + "EventID") or "0").strip() or 0),
            "channel": system.findtext(NS + "Channel") or "",
            "computer": (system.findtext(NS + "Computer") or "").strip(),
            "record_id": int((system.findtext(NS + "EventRecordID") or "0").strip() or 0),
            "time": time_created.get("SystemTime", "") if time_created is not None else "",
            "provider": provider.get("Name", "") if provider is not None else "",
        }
        data = {}
        for item in event.iter(NS + "Data"):
            if item.get("Name"):
                data[item.get("Name")] = (item.text or "").strip()
        user_data = event.find(NS + "UserData")
        if user_data is not None:  # 1102/104 keep their fields under UserData in their own namespace
            for element in user_data.iter():
                if len(element) == 0 and element.text and element.text.strip():
                    data[element.tag.rsplit("}", 1)[-1]] = element.text.strip()
        events.append((info, data))
    return events


def _when(text):
    match = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z?$", text or "")
    if not match:
        return None
    return f"{match[1]}.{(match[2] or '0')[:3].ljust(3, '0')}Z"


def _ip(value):
    if _blank(value):
        return None
    try:
        address = ipaddress.ip_address(value.strip().split("%")[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def _int(value):
    if _blank(value):
        return None
    try:
        return int(value, 16) if str(value).lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _split_user(value):
    """'DOMAIN\\user' -> (user, domain)."""
    if _blank(value):
        return None, None
    domain, _, user = value.rpartition("\\")
    return user or None, domain or None


def _hashes(value):
    found = {}
    for part in (value or "").split(","):
        name, _, digest = part.partition("=")
        name = name.strip().lower()
        if name in ("sha256", "sha1", "md5") and re.fullmatch(r"[0-9A-Fa-f]+", digest.strip()):
            found[f"process.hash.{name}"] = digest.strip().lower()
    return found


def _basename(path):
    return re.split(r"[\\/]", path)[-1] if path else None


def _body(info, payload):
    host = info["computer"] or "unknown"
    key = f"win-{host}-{SHORT.get(info['channel'], 'log')}-{info['record_id']}"
    fields = {k: (_clean(v, 1024) if isinstance(v, str) else v) for k, v in payload.pop("fields").items()
              if v not in (None, "", "-")}
    fields.update({"host.name": host, "winlog.event_id": info["event_id"], "winlog.channel": info["channel"],
                   "winlog.record_id": info["record_id"]})
    payload["summary"] = _clean(payload["summary"], 512)
    payload["source_fields"] = fields
    return {"schema_version": "1.0.0", "idempotency_key": key[:128],
            "source_event_id": f"{info['channel']}:{info['record_id']}"[:128],
            "event_time": _when(info["time"]), "time_quality": "source" if _when(info["time"]) else "unknown",
            "source_payload": payload}


def _logon(info, d):
    success = info["event_id"] == 4624
    user, domain = d.get("TargetUserName"), d.get("TargetDomainName")
    logon_type = d.get("LogonType", "")
    if success and (d.get("TargetUserSid") in SERVICE_SIDS or logon_type in ("0", "5")
                    or (user or "").endswith("$") or re.match(r"(DWM|UMFD)-\d+$", user or "")):
        return None  # the computer itself and system services log on constantly
    reason = None
    if not success:
        code = (d.get("SubStatus") if d.get("SubStatus") not in (None, "", "0x0") else d.get("Status")) or ""
        reason = FAILURE_REASONS.get(code.lower(), code or None)
    ip = _ip(d.get("IpAddress"))
    method = LOGON_TYPES.get(logon_type, f"type {logon_type}" if logon_type else None)
    where = f" from {ip}" if ip else (f" from {d['WorkstationName']}" if not _blank(d.get("WorkstationName")) else "")
    return {
        "category": "authentication", "activity": "logon", "outcome": "success" if success else "failure",
        "severity": "info" if success else "low",
        "summary": f"{'Logon' if success else 'Failed logon'} {domain + chr(92) if domain and not _blank(domain) else ''}{user}"
                   f"{where} ({method or 'unknown type'}){': ' + reason if reason else ''} on {info['computer']}",
        "fields": {"user.name": user, "user.domain": domain, "user.id": d.get("TargetUserSid"),
                   "source.ip": ip, "source.port": _int(d.get("IpPort")), "source.workstation": d.get("WorkstationName"),
                   "auth.method": method, "winlog.logon.type": _int(logon_type), "auth.failure_reason": reason,
                   "auth.package": d.get("AuthenticationPackageName") or d.get("LmPackageName"),
                   "process.executable": d.get("ProcessName"),
                   "privilege.elevated": True if d.get("ElevatedToken") == "%%1842" else None},
    }


def _explicit(info, d):
    actor, target = d.get("SubjectUserName"), d.get("TargetUserName")
    if (actor or "").endswith("$") and d.get("SubjectUserSid") in SERVICE_SIDS | {None}:
        return None
    server = d.get("TargetServerName")
    return {
        "category": "authentication", "activity": "explicit_credentials", "outcome": "success", "severity": "low",
        "summary": f"{actor} used the credentials of {target}"
                   f"{' for ' + server if not _blank(server) else ''} via {_basename(d.get('ProcessName')) or '?'} on {info['computer']}",
        "fields": {"user.name": actor, "user.domain": d.get("SubjectDomainName"), "user.target.name": target,
                   "user.target.domain": d.get("TargetDomainName"), "destination.address": server,
                   "source.ip": _ip(d.get("IpAddress")), "process.executable": d.get("ProcessName"),
                   "process.pid": _int(d.get("ProcessId"))},
    }


ACCOUNT = {4720: ("account_created", "created", "medium"), 4726: ("account_deleted", "deleted", "medium"),
           4722: ("account_enabled", "enabled", "low"), 4724: ("password_reset", "had its password reset by", "low")}


def _account(info, d):
    activity, verb, severity = ACCOUNT[info["event_id"]]
    target, actor = d.get("TargetUserName"), d.get("SubjectUserName")
    text = (f"Account {target} had its password reset by {actor}" if info["event_id"] == 4724
            else f"Account {target} {verb} by {actor}")
    return {"category": "iam", "activity": activity, "outcome": "success", "severity": severity,
            "summary": f"{text} on {info['computer']}",
            "fields": {"user.name": actor, "user.domain": d.get("SubjectDomainName"), "user.target.name": target,
                       "user.target.domain": d.get("TargetDomainName"), "user.target.id": d.get("TargetSid")}}


def _group(info, d):
    group = d.get("TargetUserName") or ""
    member = d.get("MemberName")
    if _blank(member):
        member = d.get("MemberSid")
    else:  # CN=Jane Doe,CN=Users,DC=corp,DC=example -> Jane Doe
        member = re.sub(r"^CN=((?:[^,\\]|\\.)+).*$", r"\1", member).replace("\\,", ",")
    privileged = group.lower() in PRIVILEGED_GROUPS
    return {"category": "iam", "activity": "privileged_role_granted" if privileged else "group_member_added",
            "outcome": "success", "severity": "medium" if privileged else "low",
            "summary": f"{member} added to group {group} by {d.get('SubjectUserName')} on {info['computer']}",
            "fields": {"user.name": d.get("SubjectUserName"), "user.domain": d.get("SubjectDomainName"),
                       "user.target.name": member, "user.target.id": d.get("MemberSid"), "group.name": group,
                       "group.domain": d.get("TargetDomainName"), "group.privileged": privileged,
                       "idp.role": group if privileged else None}}


def _lockout(info, d):
    return {"category": "iam", "activity": "account_locked", "outcome": "success", "severity": "medium",
            "summary": f"Account {d.get('TargetUserName')} locked out (calling computer {d.get('TargetDomainName') or '?'}) on {info['computer']}",
            "fields": {"user.name": d.get("TargetUserName"), "user.id": d.get("TargetSid"),
                       "source.workstation": d.get("TargetDomainName")}}


def _cleared(info, d):
    log = "Security" if info["event_id"] == 1102 else (d.get("Channel") or "System")
    user = d.get("SubjectUserName")
    return {"category": "configuration", "activity": "audit_log_cleared", "outcome": "success", "severity": "medium",
            "summary": f"The {log} event log was cleared by {user or 'unknown'} on {info['computer']}",
            "fields": {"user.name": user, "user.domain": d.get("SubjectDomainName"), "winlog.cleared_log": log}}


def _service(info, d):
    name, image = d.get("ServiceName"), d.get("ImagePath")
    return {"category": "configuration", "activity": "service_installed", "outcome": "success", "severity": "medium",
            "summary": f"Service installed: {name} -> {image} (runs as {d.get('AccountName') or '?'}) on {info['computer']}",
            "fields": {"service.name": name, "process.command_line": image, "service.start_type": d.get("StartType"),
                       "service.account": d.get("AccountName"), "user.id": d.get("UserID")}}


def _task(info, d):
    content = d.get("TaskContent") or ""
    command = " ".join(x for x in (_xml_text(content, "Command"), _xml_text(content, "Arguments")) if x)
    return {"category": "configuration", "activity": "scheduled_task_created", "outcome": "success", "severity": "low",
            "summary": f"Scheduled task {d.get('TaskName')} created by {d.get('SubjectUserName')}: {command or '?'} on {info['computer']}",
            "fields": {"user.name": d.get("SubjectUserName"), "user.domain": d.get("SubjectDomainName"),
                       "task.name": d.get("TaskName"), "process.command_line": command or None}}


def _xml_text(xml_text, tag):
    match = re.search(rf"<{tag}>(.*?)</{tag}>", xml_text, re.S)
    if not match:
        return None
    return (match[1].replace("&quot;", '"').replace("&lt;", "<").replace("&gt;", ">")
            .replace("&apos;", "'").replace("&amp;", "&").strip())


def _process(info, d):
    if info["event_id"] == 1:  # Sysmon
        user, domain = _split_user(d.get("User"))
        exe, command = d.get("Image"), d.get("CommandLine")
        fields = {"process.executable": exe, "process.name": _basename(exe), "process.command_line": command,
                  "process.pid": _int(d.get("ProcessId")), "process.working_directory": d.get("CurrentDirectory"),
                  "process.parent.executable": d.get("ParentImage"), "process.parent.name": _basename(d.get("ParentImage")),
                  "process.parent.command_line": d.get("ParentCommandLine"), "process.parent.pid": _int(d.get("ParentProcessId")),
                  "process.integrity": (d.get("IntegrityLevel") or "").lower() or None,
                  "process.original_name": d.get("OriginalFileName"), "process.signed_company": d.get("Company"),
                  "process.description": d.get("Description"), "process.product": d.get("Product"),
                  "process.parent.user": d.get("ParentUser"),
                  "process.session": d.get("LogonId"), "user.name": user, "user.domain": domain,
                  **_hashes(d.get("Hashes"))}
    else:  # 4688
        exe, command = d.get("NewProcessName"), d.get("CommandLine")
        user, domain = d.get("SubjectUserName"), d.get("SubjectDomainName")
        if not _blank(d.get("TargetUserName")):
            user, domain = d.get("TargetUserName"), d.get("TargetDomainName")
        fields = {"process.executable": exe, "process.name": _basename(exe), "process.command_line": command,
                  "process.pid": _int(d.get("NewProcessId")), "process.parent.executable": d.get("ParentProcessName"),
                  "process.parent.name": _basename(d.get("ParentProcessName")), "process.parent.pid": _int(d.get("ProcessId")),
                  "process.integrity": INTEGRITY.get(d.get("MandatoryLabel")), "user.name": user, "user.domain": domain}
    if (fields.get("user.name") or "").endswith("$") or fields.get("user.name") in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"):
        fields["user.system_account"] = True
    elevated = fields.get("process.integrity") in ("high", "system")
    return {"category": "process", "activity": "process_started", "outcome": "success", "severity": "info",
            "summary": f"{fields.get('user.name') or '?'}{' (elevated)' if elevated else ''} ran {command or exe} on {info['computer']}",
            "fields": fields}


def _connection(info, d):
    destination = _ip(d.get("DestinationIp"))
    source = _ip(d.get("SourceIp"))
    if destination and ipaddress.ip_address(destination).is_loopback:
        return None
    if ((destination, _int(d.get("DestinationPort"))) in SELF_ENDPOINTS
            and (_basename(d.get("Image")) or "").lower() in SELF_PROGRAMS):
        return None  # the collector's own uploads to SENTINEL
    user, domain = _split_user(d.get("User"))
    exe = d.get("Image")
    inbound = d.get("Initiated", "").lower() == "false"
    host = d.get("DestinationHostname")
    target = f"{host + ' ' if not _blank(host) else ''}{destination}:{d.get('DestinationPort')}"
    return {"category": "network", "activity": "connection_started" if not inbound else "connection_accepted",
            "outcome": "success", "severity": "info",
            "summary": f"{_basename(exe) or '?'} ({user or '?'}) {'accepted a connection from' if inbound else 'connected to'} "
                       f"{source + ':' + str(d.get('SourcePort')) if inbound else target} on {info['computer']}",
            "fields": {"process.executable": exe, "process.name": _basename(exe), "process.pid": _int(d.get("ProcessId")),
                       "user.name": user, "user.domain": domain, "network.transport": (d.get("Protocol") or "").lower() or None,
                       "source.ip": source, "source.port": _int(d.get("SourcePort")),
                       "destination.ip": destination, "destination.port": _int(d.get("DestinationPort")),
                       "destination.domain": None if _blank(host) else host.lower(),
                       "network.direction": "inbound" if inbound else "outbound"}}


def _defender(info, d):
    detected = info["event_id"] == 1116
    threat, path = d.get("Threat Name"), d.get("Path") or ""
    command = file = None
    for part in path.split(";"):  # e.g. "file:_C:\\x.exe;CmdLine:_C:\\Windows\\System32\\certutil.exe -urlcache ..."
        kind, _, value = part.partition(":_")
        if kind.strip().lower() == "cmdline" and not command:
            command = value.strip()
        elif kind.strip().lower() == "file" and not file:
            file = value.strip()
    user, domain = _split_user(d.get("Detection User"))
    action = None if _blank(d.get("Action Name")) or d.get("Action Name") == "Not Applicable" else d.get("Action Name")
    where = file or command or (_basename(d.get("Process Name")) if not _blank(d.get("Process Name")) else None)
    return {"category": "malware", "activity": "malware_detected" if detected else "malware_action_taken",
            "outcome": "success", "severity": "medium",
            "summary": f"Microsoft Defender {'detected' if detected else 'acted on'} {threat or 'a threat'}"
                       f" ({d.get('Severity Name') or '?'}){' in ' + where if where else ''}{': ' + action if action else ''}"
                       f" on {info['computer']}",
            "fields": {"threat.name": threat, "threat.severity": d.get("Severity Name"), "threat.category": d.get("Category Name"),
                       "antivirus.product": "Microsoft Defender", "antivirus.action": action,
                       "antivirus.detection_source": d.get("Source Name"), "file.path": file,
                       "process.command_line": command,
                       "process.executable": None if _blank(d.get("Process Name")) else d.get("Process Name"),
                       "user.name": user, "user.domain": domain}}


HANDLERS = {
    ("Security", 4624): _logon, ("Security", 4625): _logon, ("Security", 4648): _explicit,
    ("Security", 4688): _process, ("Security", 4698): _task, ("Security", 4720): _account,
    ("Security", 4722): _account, ("Security", 4724): _account, ("Security", 4726): _account,
    ("Security", 4728): _group, ("Security", 4732): _group, ("Security", 4756): _group,
    ("Security", 4740): _lockout, ("Security", 1102): _cleared, ("System", 104): _cleared,
    ("System", 7045): _service, ("Microsoft-Windows-Sysmon/Operational", 1): _process,
    ("Microsoft-Windows-Sysmon/Operational", 3): _connection,
    (DEFENDER, 1116): _defender, (DEFENDER, 1117): _defender,
}


def build_event(info, data):
    """Normalized submission for one Windows event, or None when it is not collected."""
    handler = HANDLERS.get((info["channel"], info["event_id"]))
    if handler is None:
        return None
    payload = handler(info, data)
    return _body(info, payload) if payload else None


# --- reading the live logs ------------------------------------------------------------------------
def wevtutil(*args):
    result = subprocess.run(["wevtutil", *args], capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=60)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip()[:300] or f"wevtutil exited {result.returncode}")
    return result.stdout


def latest_record(channel):
    events = parse_xml(wevtutil("qe", channel, "/c:1", "/rd:true", "/f:xml"))
    return events[0][0]["record_id"] if events else 0


def read_after(channel, record_id):
    query = QUERIES[channel].replace("*[System[(", f"*[System[EventRecordID>{int(record_id)} and (", 1)
    return parse_xml(wevtutil("qe", channel, f"/q:{query}", f"/c:{BATCH}", "/rd:false", "/f:xml"))


def read_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(path, state):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    temporary = f"{path}.tmp"
    with open(temporary, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(temporary, path)


def remember_self(api_url):
    """Note the ingestion endpoint so the collector's own uploads are not reported back (see SELF_ENDPOINTS)."""
    from urllib.parse import urlsplit
    parts = urlsplit(api_url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    host = parts.hostname or ""
    try:
        addresses = {str(ipaddress.ip_address(host))}
    except ValueError:
        try:
            addresses = {info[4][0] for info in socket.getaddrinfo(host, port)}
        except OSError:
            addresses = set()
    SELF_ENDPOINTS.update((address, port) for address in addresses)


class RotatingLog:
    """stdout replacement for the background task: append to a file, keep it under max_bytes (one old copy)."""

    def __init__(self, path, max_bytes=5 * 1024 * 1024):
        self.path, self.max_bytes = Path(path), max_bytes
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.path, "a", encoding="utf-8")

    def write(self, text):
        if self.fh.tell() > self.max_bytes:
            self.fh.close()
            os.replace(self.path, self.path.with_suffix(self.path.suffix + ".1"))
            self.fh = open(self.path, "a", encoding="utf-8")
        stamp = time.strftime("%Y-%m-%d %H:%M:%S ")
        self.fh.write("".join(stamp + line if line.strip() else line for line in text.splitlines(True)))
        return len(text)

    def flush(self):
        self.fh.flush()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", required=True)
    p.add_argument("--ca-file", help="CA certificate that signed the SENTINEL ingestion certificate")
    p.add_argument("--tenant", required=True)
    p.add_argument("--key-id", required=True)
    p.add_argument("--private-key-file", required=True)
    p.add_argument("--state-file", default=os.path.join(os.environ.get("ProgramData", os.path.expanduser("~")),
                                                        "SentinelAI", "windows-collector-state.json"))
    p.add_argument("--follow", action="store_true")
    p.add_argument("--start-at-end", action="store_true", help="first run: skip existing history")
    p.add_argument("--input-file", help="read wevtutil XML output once (testing)")
    p.add_argument("--log-file", help="write output here (rotated at 5 MB) instead of the console")
    args = p.parse_args(argv)
    if args.log_file:
        sys.stdout = sys.stderr = RotatingLog(args.log_file)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", args.tenant):
        raise SystemExit("invalid --tenant")
    sender = Sender(args.api, args.tenant, args.key_id, args.private_key_file, ca_file=args.ca_file)
    remember_self(args.api)
    counts = {"accepted": 0, "duplicate": 0, "rejected": 0, "skipped": 0}

    def handle(events):
        for info, data in events:
            body = build_event(info, data)
            if body is None:
                counts["skipped"] += 1
                continue
            outcome, detail = sender.send(body)
            counts[outcome] += 1
            print(f"{outcome:9} {body['source_payload']['summary']}" + (f"  [{detail}]" if outcome == "rejected" else ""),
                  flush=True)
            if outcome == "rejected" and detail.startswith("gave up"):
                raise SystemExit("API unavailable; stopping without advancing the cursor so nothing is lost.")

    print(f"Windows collector started (tenant {args.tenant}, host {socket.gethostname()})", flush=True)
    try:
        if args.input_file:
            handle(parse_xml(Path(args.input_file).read_text(encoding="utf-8", errors="replace")))
            return
        state = read_state(args.state_file)
        while True:
            for channel in CHANNELS:
                try:
                    if channel not in state:
                        state[channel] = latest_record(channel) if args.start_at_end else 0
                    newest = latest_record(channel)
                    if newest < state[channel]:  # the log was cleared: record numbers start again
                        state[channel] = 0
                    while True:
                        events = read_after(channel, state[channel])
                        if not events:
                            break
                        handle(events)
                        state[channel] = max(info["record_id"] for info, _ in events)
                        write_state(args.state_file, state)
                        if len(events) < BATCH:
                            break
                except (RuntimeError, ET.ParseError, subprocess.TimeoutExpired) as error:
                    print(f"warning   {channel}: {error}", flush=True)  # e.g. Sysmon not installed yet
            write_state(args.state_file, state)
            if not args.follow:
                break
            time.sleep(5)
    except KeyboardInterrupt:
        pass
    finally:
        print("Totals: " + ", ".join(f"{name}={value}" for name, value in counts.items()), flush=True)


if __name__ == "__main__":
    main()
