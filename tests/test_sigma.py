"""H4 part 2b: Sigma rule import - converter semantics, refusals, safe YAML, shipped content, speed and false alarms."""
import json
import time
from pathlib import Path

import pytest
import yaml

from backend.detections import engine
from backend.detections.rules import DEFAULT_GROUPING, RULES, SIGMA_RULES, DetectionRule, _validate_rule
from backend.detections.sigma import Unsupported, convert

CONTENT = Path(__file__).resolve().parents[1] / "backend" / "detections" / "content" / "sigma_rules.json"
SIGMA_ID = "97a80ec7-0e2f-4d05-9ef4-65760e634f6b"


def _rule(detection, product="windows", level="high", **extra):
    document = {"title": "Test rule", "id": SIGMA_ID, "status": "test", "level": level, "author": "Tester",
                "logsource": {"category": "process_creation", "product": product}, "detection": detection,
                "tags": ["attack.discovery", "attack.t1033", "attack.t1059.001"], **extra}
    data = convert(document, "rules/windows/process_creation/test.yml")
    rule = DetectionRule(enabled=True, **{**data, "mitre": tuple(data["mitre"])})
    _validate_rule(rule)
    return rule


def _event(windows=True, **fields):
    names = {"cmd": "process.command_line", "image": "process.executable", "parent": "process.parent.executable",
             "user": "user.name", "ofn": "process.original_name"}
    source = {names[k]: v for k, v in fields.items()}
    if windows:
        source["winlog.channel"] = "Microsoft-Windows-Sysmon/Operational"
    return {"payload": {"category": "process", "extensions": {"source_fields": source}}}


def _fires(rule, **kwargs):
    return engine.evaluate(rule, _event(**kwargs))[0]


# --- the real SigmaHQ rule "Security Privileges Enumeration Via Whoami.EXE" (DRL 1.1) ------------------
WHOAMI_PRIV = """
title: Security Privileges Enumeration Via Whoami.EXE
id: 97a80ec7-0e2f-4d05-9ef4-65760e634f6b
status: test
description: Detects a whoami.exe executed with the /priv command line flag instructing the tool to show all current user privileges. This is often used after a privilege escalation attempt.
author: Florian Roth (Nextron Systems)
tags:
    - attack.privilege-escalation
    - attack.discovery
    - attack.t1033
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\\whoami.exe'
        - OriginalFileName: 'whoami.exe'
    selection_cli:
        CommandLine|contains:
            - ' /priv'
            - ' -priv'
    condition: all of selection_*
falsepositives:
    - Unknown
level: high
"""


def test_real_sigma_rule_converts_and_matches():
    data = convert(yaml.safe_load(WHOAMI_PRIV), "rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml")
    rule = DetectionRule(enabled=True, **{**data, "mitre": tuple(data["mitre"])})
    _validate_rule(rule)
    assert rule.rule_id == "drl_sigma_97a80ec70e2f4d059ef46576" and rule.alert_severity == "high"
    assert rule.mitre == ("T1033",) and "Florian Roth" in rule.origin and "Detection Rule License 1.1" in rule.origin
    assert rule.origin.endswith("proc_creation_win_whoami_priv_discovery.yml")
    assert _fires(rule, image="C:\\Windows\\System32\\whoami.exe", cmd="whoami /priv")
    assert _fires(rule, image="C:\\Temp\\renamed.exe", ofn="whoami.exe", cmd="renamed.exe -priv")  # renamed binary
    assert not _fires(rule, image="C:\\Windows\\System32\\whoami.exe", cmd="whoami")
    assert not _fires(rule, windows=False, image="/usr/bin/whoami.exe", cmd="whoami.exe /priv")  # Windows rule only


@pytest.mark.parametrize("detection,hit,miss", [
    ({"sel": {"Image|endswith": "\\cmd.exe"}, "condition": "sel"}, {"image": "C:\\Windows\\cmd.exe"}, {"image": "C:\\cmd.exe.bak"}),
    ({"sel": {"Image|startswith": "C:\\Users\\"}, "condition": "sel"}, {"image": "c:\\users\\bob\\x.exe"}, {"image": "D:\\Users\\x.exe"}),
    ({"sel": {"CommandLine": "whoami"}, "condition": "sel"}, {"cmd": "WHOAMI"}, {"cmd": "whoami /all"}),  # exact, any case
    # Sigma spec: \* is a literal asterisk; a backslash followed by a wildcard is written \\*
    ({"sel": {"CommandLine": "*\\Temp\\\\*.exe"}, "condition": "sel"}, {"cmd": "c:\\temp\\a.exe"}, {"cmd": "c:\\temp\\a.dll"}),
    ({"sel": {"CommandLine|contains": "a\\*b"}, "condition": "sel"}, {"cmd": "xa*bx"}, {"cmd": "xaZZbx"}),
    ({"sel": {"CommandLine|contains|all": ["-nop", "-w hidden"]}, "condition": "sel"},
     {"cmd": "powershell -nop -w hidden -c x"}, {"cmd": "powershell -nop -c x"}),
    ({"sel": {"CommandLine|contains|windash": " -enc "}, "condition": "sel"}, {"cmd": "powershell /enc AAAA"}, {"cmd": "powershell enc"}),
    ({"sel": {"CommandLine|re": r"\bnet1?\.exe\s+user\b"}, "condition": "sel"}, {"cmd": "NET.EXE user bob"}, {"cmd": "net view"}),
    ({"sel": {"CommandLine|contains": "x"}, "f": {"User|contains": "SYSTEM"}, "condition": "sel and not f"},
     {"cmd": "x", "user": "bob"}, {"cmd": "x", "user": "NT AUTHORITY\\SYSTEM"}),
    ({"a1": {"CommandLine|contains": "aa"}, "a2": {"CommandLine|contains": "bb"}, "condition": "1 of a*"}, {"cmd": "bb"}, {"cmd": "cc"}),
    ({"a1": {"CommandLine|contains": "aa"}, "a2": {"CommandLine|contains": "bb"}, "condition": "all of them"}, {"cmd": "aa bb"}, {"cmd": "aa"}),
    ({"a": {"CommandLine|contains": "aa"}, "b": {"CommandLine|contains": "bb"}, "c": {"CommandLine|contains": "cc"},
      "condition": "a and (b or c)"}, {"cmd": "aa cc"}, {"cmd": "bb cc"}),
    ({"sel": [{"Image|endswith": "\\a.exe"}, {"CommandLine|contains": "zz"}], "condition": "sel"}, {"cmd": "zz"}, {"cmd": "yy"}),
    ({"sel": {"CommandLine|contains": "x"}, "f": {"ParentImage": None}, "condition": "sel and not f"},
     {"cmd": "x", "parent": "C:\\p.exe"}, {"cmd": "x"}),  # null = field absent
    ({"sel": {"CommandLine|contains": [f"v{i:03}" for i in range(40)]}, "condition": "sel"}, {"cmd": "v039"}, {"cmd": "v040"}),
])
def test_converter_semantics(detection, hit, miss):
    rule = _rule(detection)
    assert _fires(rule, **hit), hit
    assert not _fires(rule, **miss), miss


@pytest.mark.parametrize("change,reason", [
    ({"logsource": {"category": "file_event", "product": "windows"}}, "log source"),
    ({"logsource": {"category": "process_creation", "product": "macos"}}, "log source"),
    ({"detection": {"keywords": ["mimikatz"], "condition": "keywords"}}, "keyword"),
    ({"detection": {"sel": {"Hashes|contains": "IMPHASH=AA"}, "condition": "sel"}}, "Hashes"),
    ({"detection": {"sel": {"CommandLine|base64offset|contains": "x"}, "condition": "sel"}}, "modifier"),
    ({"detection": {"sel": {"CommandLine": "x"}, "condition": "sel | count() > 5"}}, "aggregation"),
    ({"detection": {"sel": {"CommandLine": "x"}, "condition": "sel and other"}}, "unknown selection"),
    ({"detection": {"sel": {"CommandLine": "x" * 300}, "condition": "sel"}}, "longer"),
    ({"detection": {"sel": {"CommandLine|re": "("}, "condition": "sel"}}, "regular expression"),
    ({"id": "not-a-uuid"}, "Sigma id"),
    ({"level": "urgent"}, "level"),
])
def test_unsupported_rules_are_refused_with_a_reason(change, reason):
    document = {"title": "t", "id": SIGMA_ID, "status": "test", "level": "high",
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {"sel": {"CommandLine": "x"}, "condition": "sel"}, **change}
    with pytest.raises(Unsupported, match=reason):
        convert(document)


def test_yaml_is_read_safely():
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load("!!python/object/apply:os.system ['echo hacked']")


def test_shipped_content_is_valid_attributed_unique_and_grouped():
    content = json.loads(CONTENT.read_text())
    assert content["format"] == "sentinel-sigma-content/1" and len(content["rules"]) >= 500
    assert len(SIGMA_RULES) == len(content["rules"]) and {r.rule_id for r in SIGMA_RULES} <= {r.rule_id for r in RULES}
    ids = [rule.rule_id for rule in SIGMA_RULES]
    assert len(set(ids)) == len(ids) and all(i.startswith("drl_sigma_") for i in ids)
    for rule in SIGMA_RULES:
        assert "Detection Rule License 1.1" in rule.origin and rule.origin.startswith("Sigma ")
        assert rule.alert_severity in ("high", "critical") and DEFAULT_GROUPING[rule.rule_id] == (("host.name", "user.name"), 300)
        assert rule.condition["all"][0] == {"field": "payload.category", "op": "eq", "value": "process"}


def _process(exe, cmd, parent="C:\\Windows\\explorer.exe", windows=True):
    fields = {"process.command_line": cmd, "process.executable": exe, "process.name": exe.replace("/", "\\").rsplit("\\", 1)[-1],
              "process.parent.executable": parent, "process.parent.name": parent.replace("/", "\\").rsplit("\\", 1)[-1],
              "user.name": "bob", "process.integrity": "medium"}
    if windows:
        fields["winlog.channel"] = "Microsoft-Windows-Sysmon/Operational"
    return {"payload": {"category": "process", "extensions": {"source_fields": fields}}}


EVERYDAY = [
    _process("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule", "C:\\Windows\\System32\\services.exe"),
    _process("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --type=renderer'),
    _process("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -ExecutionPolicy Bypass -File C:\\scripts\\backup.ps1"),
    _process("C:\\Windows\\System32\\cmd.exe", "cmd.exe /c dir"),
    _process("C:\\Windows\\System32\\notepad.exe", "notepad.exe C:\\Users\\bob\\notes.txt"),
    _process("C:\\Program Files\\Microsoft VS Code\\Code.exe", '"C:\\Program Files\\Microsoft VS Code\\Code.exe" --version'),
    _process("C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding", "C:\\Windows\\System32\\svchost.exe"),
    _process("/usr/bin/ls", "ls -la /tmp", "/usr/bin/bash", windows=False),
    _process("/usr/bin/apt-get", "apt-get update", "/usr/bin/sudo", windows=False),
    _process("/usr/bin/git", "git pull", "/usr/bin/bash", windows=False),
    _process("/usr/bin/systemctl", "systemctl status nginx", "/usr/bin/bash", windows=False),
]


def test_everyday_programs_trigger_no_imported_rule():
    for context in EVERYDAY:
        hits = [rule.title for rule in SIGMA_RULES if engine.evaluate(rule, context)[0]]
        assert hits == [], (context["payload"]["extensions"]["source_fields"]["process.command_line"], hits)


def test_imported_rules_catch_the_lab_attacks():
    attacks = {
        "rundll32 comsvcs MiniDump": _process("C:\\Windows\\System32\\rundll32.exe",
                                              "rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Users\\Public\\l.dmp full", "C:\\Windows\\System32\\cmd.exe"),
        "vssadmin delete shadows": _process("C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", "C:\\Windows\\System32\\cmd.exe"),
        "wevtutil cl": _process("C:\\Windows\\System32\\wevtutil.exe", "wevtutil.exe cl Security", "C:\\Windows\\System32\\cmd.exe"),
    }
    for name, context in attacks.items():
        assert any(engine.evaluate(rule, context)[0] for rule in SIGMA_RULES), name


def test_all_imported_rules_stay_fast():
    started = time.perf_counter()
    for context in EVERYDAY * 3:
        for rule in SIGMA_RULES:
            engine.evaluate(rule, context)
    per_event_ms = (time.perf_counter() - started) / (len(EVERYDAY) * 3) * 1000
    assert per_event_ms < 50, per_event_ms  # ~5-10 ms measured; generous budget for slow CI machines
