"""MITRE ATT&CK (Enterprise) reference subset and detection-coverage computation.

Offline on purpose (no external call): the 14 tactics in kill-chain order and the techniques attackers use most
(the ones SENTINEL detects plus common gaps), with the tactics each belongs to. Rule MITRE IDs may be
sub-techniques (T1059.004); coverage is shown per parent technique with the sub-techniques listed.
"""
from __future__ import annotations

TACTICS = (
    ("TA0043", "Reconnaissance"), ("TA0042", "Resource Development"), ("TA0001", "Initial Access"),
    ("TA0002", "Execution"), ("TA0003", "Persistence"), ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"), ("TA0006", "Credential Access"), ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"), ("TA0009", "Collection"), ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"), ("TA0040", "Impact"),
)

# technique -> (name, tactic IDs)
TECHNIQUES = {
    "T1595": ("Active Scanning", ("TA0043",)),
    "T1592": ("Gather Victim Host Information", ("TA0043",)),
    "T1583": ("Acquire Infrastructure", ("TA0042",)),
    "T1078": ("Valid Accounts", ("TA0001", "TA0003", "TA0004", "TA0005")),
    "T1190": ("Exploit Public-Facing Application", ("TA0001",)),
    "T1566": ("Phishing", ("TA0001",)),
    "T1133": ("External Remote Services", ("TA0001", "TA0003")),
    "T1059": ("Command and Scripting Interpreter", ("TA0002",)),
    "T1204": ("User Execution", ("TA0002",)),
    "T1053": ("Scheduled Task/Job", ("TA0002", "TA0003", "TA0004")),
    "T1569": ("System Services", ("TA0002",)),
    "T1047": ("Windows Management Instrumentation", ("TA0002",)),
    "T1136": ("Create Account", ("TA0003",)),
    "T1098": ("Account Manipulation", ("TA0003", "TA0004")),
    "T1543": ("Create or Modify System Process", ("TA0003", "TA0004")),
    "T1547": ("Boot or Logon Autostart Execution", ("TA0003", "TA0004")),
    "T1505": ("Server Software Component (web shell)", ("TA0003",)),
    "T1548": ("Abuse Elevation Control Mechanism", ("TA0004", "TA0005")),
    "T1068": ("Exploitation for Privilege Escalation", ("TA0004",)),
    "T1027": ("Obfuscated Files or Information", ("TA0005",)),
    "T1140": ("Deobfuscate/Decode Files or Information", ("TA0005",)),
    "T1036": ("Masquerading", ("TA0005",)),
    "T1070": ("Indicator Removal", ("TA0005",)),
    "T1562": ("Impair Defenses", ("TA0005",)),
    "T1218": ("System Binary Proxy Execution", ("TA0005",)),
    "T1556": ("Modify Authentication Process", ("TA0005", "TA0006", "TA0003")),
    "T1110": ("Brute Force", ("TA0006",)),
    "T1003": ("OS Credential Dumping", ("TA0006",)),
    "T1555": ("Credentials from Password Stores", ("TA0006",)),
    "T1558": ("Steal or Forge Kerberos Tickets", ("TA0006",)),
    "T1046": ("Network Service Discovery", ("TA0007",)),
    "T1087": ("Account Discovery", ("TA0007",)),
    "T1082": ("System Information Discovery", ("TA0007",)),
    "T1069": ("Permission Groups Discovery", ("TA0007",)),
    "T1083": ("File and Directory Discovery", ("TA0007",)),
    "T1018": ("Remote System Discovery", ("TA0007",)),
    "T1021": ("Remote Services", ("TA0008",)),
    "T1570": ("Lateral Tool Transfer", ("TA0008",)),
    "T1550": ("Use Alternate Authentication Material", ("TA0008", "TA0005")),
    "T1005": ("Data from Local System", ("TA0009",)),
    "T1560": ("Archive Collected Data", ("TA0009",)),
    "T1071": ("Application Layer Protocol", ("TA0011",)),
    "T1573": ("Encrypted Channel", ("TA0011",)),
    "T1105": ("Ingress Tool Transfer", ("TA0011",)),
    "T1572": ("Protocol Tunneling", ("TA0011",)),
    "T1041": ("Exfiltration Over C2 Channel", ("TA0010",)),
    "T1048": ("Exfiltration Over Alternative Protocol", ("TA0010",)),
    "T1567": ("Exfiltration Over Web Service", ("TA0010",)),
    "T1490": ("Inhibit System Recovery", ("TA0040",)),
    "T1486": ("Data Encrypted for Impact", ("TA0040",)),
    "T1489": ("Service Stop", ("TA0040",)),
    "T1485": ("Data Destruction", ("TA0040",)),
}


# Names and tactics for further techniques that imported (Sigma) rules map to. Shown in the matrix and counted as
# "additional coverage"; the core benchmark above stays fixed so the percentage cannot inflate itself.
EXTRA_TECHNIQUES = {
    "T1012": ("Query Registry", ("TA0007",)), "T1014": ("Rootkit", ("TA0005",)),
    "T1033": ("System Owner/User Discovery", ("TA0007",)),
    "T1037": ("Boot or Logon Initialization Scripts", ("TA0003", "TA0004")),
    "T1049": ("System Network Connections Discovery", ("TA0007",)), "T1055": ("Process Injection", ("TA0005", "TA0004")),
    "T1090": ("Proxy", ("TA0011",)), "T1095": ("Non-Application Layer Protocol", ("TA0011",)),
    "T1102": ("Web Service", ("TA0011",)), "T1106": ("Native API", ("TA0002",)), "T1112": ("Modify Registry", ("TA0005",)),
    "T1114": ("Email Collection", ("TA0009",)), "T1124": ("System Time Discovery", ("TA0007",)),
    "T1127": ("Trusted Developer Utilities Proxy Execution", ("TA0005",)), "T1132": ("Data Encoding", ("TA0011",)),
    "T1134": ("Access Token Manipulation", ("TA0005", "TA0004")), "T1135": ("Network Share Discovery", ("TA0007",)),
    "T1176": ("Browser/Software Extensions", ("TA0003",)), "T1185": ("Browser Session Hijacking", ("TA0009",)),
    "T1187": ("Forced Authentication", ("TA0006",)), "T1197": ("BITS Jobs", ("TA0005", "TA0003")),
    "T1201": ("Password Policy Discovery", ("TA0007",)), "T1202": ("Indirect Command Execution", ("TA0005",)),
    "T1203": ("Exploitation for Client Execution", ("TA0002",)), "T1210": ("Exploitation of Remote Services", ("TA0008",)),
    "T1212": ("Exploitation for Credential Access", ("TA0006",)), "T1216": ("System Script Proxy Execution", ("TA0005",)),
    "T1219": ("Remote Access Tools", ("TA0011",)), "T1220": ("XSL Script Processing", ("TA0005",)),
    "T1482": ("Domain Trust Discovery", ("TA0007",)), "T1496": ("Resource Hijacking", ("TA0040",)),
    "T1518": ("Software Discovery", ("TA0007",)), "T1526": ("Cloud Service Discovery", ("TA0007",)),
    "T1528": ("Steal Application Access Token", ("TA0006",)), "T1539": ("Steal Web Session Cookie", ("TA0006",)),
    "T1542": ("Pre-OS Boot", ("TA0005", "TA0003")), "T1546": ("Event Triggered Execution", ("TA0003", "TA0004")),
    "T1552": ("Unsecured Credentials", ("TA0006",)), "T1553": ("Subvert Trust Controls", ("TA0005",)),
    "T1557": ("Adversary-in-the-Middle", ("TA0006", "TA0009")), "T1563": ("Remote Service Session Hijacking", ("TA0008",)),
    "T1564": ("Hide Artifacts", ("TA0005",)), "T1565": ("Data Manipulation", ("TA0040",)),
    "T1574": ("Hijack Execution Flow", ("TA0003", "TA0004", "TA0005")), "T1587": ("Develop Capabilities", ("TA0042",)),
    "T1588": ("Obtain Capabilities", ("TA0042",)), "T1590": ("Gather Victim Network Information", ("TA0043",)),
    "T1608": ("Stage Capabilities", ("TA0042",)), "T1615": ("Group Policy Discovery", ("TA0007",)),
    "T1620": ("Reflective Code Loading", ("TA0005",)), "T1649": ("Steal or Forge Authentication Certificates", ("TA0006",)),
}


def parent(technique_id):
    return technique_id.split(".", 1)[0]


def coverage(rules, rule_alerts=None, observed=None):
    """Matrix of tactics -> techniques with the rules covering each.

    rules: objects with rule_id, title, alert_severity, enabled, mitre
    rule_alerts: {rule_id: alert count in the period}; observed: {technique_id: count} seen in IDS signatures
    """
    rule_alerts, observed = rule_alerts or {}, observed or {}
    by_technique = {}
    for rule in rules:
        for technique in getattr(rule, "mitre", ()) or ():
            entry = by_technique.setdefault(parent(technique), {"rules": [], "sub_techniques": set(), "ids": set()})
            if "." in technique:
                entry["sub_techniques"].add(technique)
            if rule.rule_id not in entry["ids"]:  # one row per rule, even when it names several sub-techniques
                entry["ids"].add(rule.rule_id)
                entry["rules"].append({"rule_id": rule.rule_id, "title": rule.title, "severity": rule.alert_severity,
                                       "enabled": rule.enabled, "alerts": rule_alerts.get(rule.rule_id, 0)})
    ids_seen = {}
    for technique, count in observed.items():
        ids_seen[parent(technique)] = ids_seen.get(parent(technique), 0) + count
    known = {**EXTRA_TECHNIQUES, **TECHNIQUES}
    for technique in set(by_technique) | set(ids_seen):
        known.setdefault(technique, (technique, ()))  # mapped but not in the reference subset: listed under "Other"
    matrix = []
    for tactic_id, tactic_name in TACTICS + (("other", "Other"),):
        techniques = []
        for technique, (name, tactics) in sorted(known.items()):
            if (tactic_id in tactics) or (tactic_id == "other" and not tactics):
                entry = by_technique.get(technique, {"rules": [], "sub_techniques": set()})
                status = ("detected" if any(r["alerts"] for r in entry["rules"]) or ids_seen.get(technique)
                          else "covered" if entry["rules"] else "gap")
                techniques.append({"id": technique, "name": name, "status": status, "rules": entry["rules"],
                                   "sub_techniques": sorted(entry["sub_techniques"]), "ids_signature_hits": ids_seen.get(technique, 0)})
        if techniques or tactic_id != "other":
            matrix.append({"id": tactic_id, "name": tactic_name, "techniques": techniques})
    status = {t["id"]: t["status"] for tactic in matrix for t in tactic["techniques"]}  # one per technique
    return {"tactics": matrix,
            "summary": {"reference_techniques": len(TECHNIQUES),
                        "covered": sum(1 for t in TECHNIQUES if status.get(t) in ("covered", "detected")),
                        "detected": sum(1 for t in TECHNIQUES if status.get(t) == "detected"),
                        "additional_covered": sum(1 for t, v in status.items() if t not in TECHNIQUES and v != "gap"),
                        "outside_reference": sorted(t for t in status if t not in TECHNIQUES and t not in EXTRA_TECHNIQUES),
                        "rules_mapped": sum(1 for r in rules if getattr(r, "mitre", ())), "rules_total": len(rules)}}
