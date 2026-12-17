"""Versioned detection rule definitions for the deterministic engine.

Rules are platform-defined code constants (identical for every tenant); alert
*results* are tenant-scoped. Only fields that exist in the accepted normalized
event contract are referenced. Unknown or future telemetry is deliberately not
modeled. Definitions are validated at import time so an invalid rule can never
reach the runtime matching path.
"""
import re
from dataclasses import dataclass

SEVERITIES = ("info", "low", "medium", "high", "critical")
_OPERATORS = ("eq", "neq", "in", "gte", "lte", "exists", "contains", "startswith", "matches")
_MAX_PATTERN = 200
_RULE_ID = re.compile(r"^drl_[a-z0-9_]{3,64}$")
_MAX_CLAUSES = 16


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    version: int
    enabled: bool
    alert_severity: str
    title: str
    description: str
    rationale: str
    condition: dict
    mitre: tuple = ()  # MITRE ATT&CK technique IDs, e.g. ("T1059.004",)
    origin: str = ""   # where an imported rule comes from (e.g. Sigma rule id, author, licence, link); "" = SENTINEL


def _validate_clause(clause, where):
    if not isinstance(clause, dict) or set(clause) != {"field", "op", "value"}:
        raise ValueError(f"{where}: clause must have exactly field/op/value")
    if not isinstance(clause["field"], str) or not clause["field"] or len(clause["field"]) > 64:
        raise ValueError(f"{where}: field is invalid")
    if clause["op"] not in _OPERATORS:
        raise ValueError(f"{where}: unsupported operator")
    if clause["op"] == "in" and not (isinstance(clause["value"], list) and 1 <= len(clause["value"]) <= 16):
        raise ValueError(f"{where}: in-operator requires a bounded value list")
    if clause["op"] in ("contains", "startswith", "matches"):
        values = clause["value"] if isinstance(clause["value"], list) else [clause["value"]]
        if not 1 <= len(values) <= 16 or any(not isinstance(v, str) or not v or len(v) > _MAX_PATTERN for v in values):
            raise ValueError(f"{where}: text operators need 1-16 non-empty strings of at most {_MAX_PATTERN} characters")
        if clause["op"] == "matches":
            for value in values:
                try:
                    re.compile(value)
                except re.error as exc:
                    raise ValueError(f"{where}: invalid pattern {value!r}: {exc}") from exc


_MAX_DEPTH = 8
_MAX_GROUP = 32
_MAX_LEAVES = 128


def _validate_condition(condition, where):
    """One top-level all/any group; items are clauses, nested all/any groups or a {"not": item}; bounded."""
    if not isinstance(condition, dict) or len(condition) != 1 or next(iter(condition)) not in ("all", "any"):
        raise ValueError(f"{where}: condition must be a single all/any combinator")
    leaves = _validate_node(condition, where, 1)
    if leaves > _MAX_LEAVES:
        raise ValueError(f"{where}: condition has more than {_MAX_LEAVES} clauses")


def _validate_node(node, where, depth):
    if depth > _MAX_DEPTH:
        raise ValueError(f"{where}: condition nested deeper than {_MAX_DEPTH}")
    if isinstance(node, dict) and "field" in node:
        _validate_clause(node, where)
        return 1
    if not isinstance(node, dict) or len(node) != 1:
        raise ValueError(f"{where}: item must be a clause, an all/any group or a not")
    (kind, items), = node.items()
    if kind == "not":
        return _validate_node(items, f"{where}.not", depth + 1)
    if kind not in ("all", "any"):
        raise ValueError(f"{where}: combinator must be all, any or not")
    limit = _MAX_CLAUSES if depth == 1 and all(isinstance(i, dict) and "field" in i for i in items or []) else _MAX_GROUP
    if not isinstance(items, list) or not 1 <= len(items) <= limit:
        raise ValueError(f"{where}: condition must contain 1..{limit} clauses")
    return sum(_validate_node(item, f"{where}.{kind}[{index}]", depth + 1) for index, item in enumerate(items))


def _validate_rule(rule):
    if not _RULE_ID.fullmatch(rule.rule_id):
        raise ValueError(f"rule_id is invalid: {rule.rule_id}")
    if not isinstance(rule.version, int) or isinstance(rule.version, bool) or rule.version < 1:
        raise ValueError(f"{rule.rule_id}: version must be a positive integer")
    if rule.alert_severity not in SEVERITIES:
        raise ValueError(f"{rule.rule_id}: alert severity is invalid")
    if not isinstance(rule.enabled, bool):
        raise ValueError(f"{rule.rule_id}: enabled must be a boolean")
    for text in (rule.title, rule.description, rule.rationale):
        if not isinstance(text, str) or not text.strip() or len(text) > 500:
            raise ValueError(f"{rule.rule_id}: title/description/rationale are required and bounded")
    _validate_condition(rule.condition, rule.rule_id)


AUTH_LOGIN_FAILURE = DetectionRule(
    rule_id="drl_sentinel_auth_login_failure",
    version=2,  # v2 (2026-12-12): medium -> info; brute force is raised by behavior rules
    enabled=True,
    alert_severity="info",
    title="Authentication login failure",
    description=(
        "Fires on every accepted normalized event whose category is "
        "'authentication' and whose outcome is 'failure'."
    ),
    rationale=(
        "A failed authentication outcome is the most basic deterministic "
        "signal available in the v1 event contract; it may indicate wrong "
        "passwords, credential stuffing or account lockout pressure, but a "
        "single failure is routine, so it is recorded at info severity. "
        "Repeated failures are escalated by the behavior rules (brute force, "
        "success after failures)."
    ),
    condition={"all": [
        {"field": "payload.category", "op": "eq", "value": "authentication"},
        {"field": "payload.outcome", "op": "eq", "value": "failure"},
    ]},
    mitre=("T1110",),
)

GENERIC_HIGH_SEVERITY = DetectionRule(
    rule_id="drl_sentinel_generic_severity_high",
    version=1,
    enabled=True,
    alert_severity="high",
    title="Source reported high severity",
    description=(
        "Fires when the source-supplied severity maps to a normalized ordinal "
        "of 4 or 5 (sentinel-severity-map/1), regardless of category."
    ),
    rationale=(
        "The normalized severity ordinal is assigned deterministically at "
        "ingestion; a value of 4 or higher means the source itself classified "
        "the activity as high or critical, which warrants triage even when "
        "no category-specific rule exists."
    ),
    condition={"all": [
        {"field": "payload.severity.normalized", "op": "gte", "value": 4},
    ]},
)

OUTCOME_UNKNOWN = DetectionRule(
    rule_id="drl_sentinel_generic_outcome_unknown",
    version=1,
    enabled=True,
    alert_severity="low",
    title="Activity outcome could not be determined",
    description=(
        "Fires when the accepted event declares outcome 'unknown', meaning "
        "the source could not determine whether the activity succeeded."
    ),
    rationale=(
        "An unknown outcome is not an attack signal by itself, but it marks "
        "telemetry that analysts cannot rely on for success/failure "
        "correlation; surfacing it keeps coverage gaps visible."
    ),
    condition={"all": [
        {"field": "payload.outcome", "op": "eq", "value": "unknown"},
    ]},
)

EVENT_TIME_UNAVAILABLE = DetectionRule(
    rule_id="drl_sentinel_event_time_unavailable",
    version=1,
    enabled=True,
    alert_severity="info",
    title="Event time missing or unreliable",
    description=(
        "Fires when the platform recorded time_quality as 'unknown' or "
        "'unavailable' for the accepted event."
    ),
    rationale=(
        "Without a reliable source event time, time-based correlation and "
        "timeline reconstruction are weakened; the platform already flags "
        "this quality at ingestion and this rule makes it triageable."
    ),
    condition={"all": [
        {"field": "event.time_quality", "op": "in", "value": ["unknown", "unavailable"]},
    ]},
)

PRIVILEGED_ROLE_GRANTED = DetectionRule(
    rule_id="drl_sentinel_iam_privileged_role_granted",
    version=1, enabled=True, alert_severity="high",
    title="Privileged role granted",
    description=("Fires when an identity provider reports that an administrative role "
                 "(realm-admin, manage-users, any *admin* role, ...) was granted to a user."),
    rationale=("Granting administrative rights is a common persistence and privilege-escalation "
               "step. Confirm the change was requested and approved."),
    condition={"all": [
        {"field": "payload.category", "op": "eq", "value": "iam"},
        {"field": "payload.activity", "op": "eq", "value": "privileged_role_granted"},
    ]},
    mitre=("T1098",),
)

MFA_OR_CREDENTIAL_REMOVED = DetectionRule(
    rule_id="drl_sentinel_iam_mfa_removed",
    version=1, enabled=True, alert_severity="medium",
    title="MFA or credential removed",
    description="Fires when a user's second factor (OTP) or another credential is removed.",
    rationale=("Removing MFA weakens the account and often precedes account takeover. "
               "Confirm with the user that they made the change."),
    condition={"all": [
        {"field": "payload.category", "op": "eq", "value": "iam"},
        {"field": "payload.activity", "op": "in", "value": ["mfa_removed", "credential_removed"]},
    ]},
    mitre=("T1556.006", "T1098"),
)

PROCESS = {"field": "payload.category", "op": "eq", "value": "process"}

PROC_REVERSE_SHELL = DetectionRule(
    rule_id="drl_sentinel_proc_reverse_shell", version=1, enabled=True, alert_severity="high",
    title="Reverse shell command",
    description="A command line opens an interactive shell over the network (/dev/tcp, nc -e, socat exec, Python socket).",
    rationale=("Reverse shells give an attacker remote interactive control. Legitimate administration "
               "almost never does this; isolate the host and check the parent process and user."),
    condition={"all": [PROCESS, {"field": "fields.process.command_line", "op": "matches", "value": [
        r"/dev/(tcp|udp)/[^\s/]+/\d+", r"\b(nc|ncat|netcat)\b[^|;]*\s-(e|c)\s",
        r"\bsocat\b[^|;]*\bexec:", r"\bpython[23]?\b.*\bsocket\b.*\b(dup2|pty\.spawn)\b"]}]},
    mitre=("T1059.004",),
)

PROC_DOWNLOAD_EXECUTE = DetectionRule(
    rule_id="drl_sentinel_proc_download_execute", version=1, enabled=True, alert_severity="high",
    title="Download and execute",
    description="A command downloads content with curl or wget and runs it with a shell, or downloads, makes executable and runs.",
    rationale=("Piping a download straight into a shell is the most common way to run a first-stage payload. "
               "Fetch the URL safely, check what ran next on the host and whether the source is known."),
    condition={"all": [PROCESS, {"field": "fields.process.command_line", "op": "matches", "value": [
        r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
        r"\b(curl|wget)\b[^;&]*\s(-o|-O|--output)\s*\S+.*(&&|;)\s*(chmod\s+\+?[0-7x]+|\S*/tmp/)"]}]},
    mitre=("T1105", "T1059.004"),
)

PROC_EXEC_FROM_TEMP = DetectionRule(
    rule_id="drl_sentinel_proc_exec_from_temp", version=1, enabled=True, alert_severity="medium",
    title="Program run from a temporary folder",
    description="A program was started from /tmp, /var/tmp or /dev/shm.",
    rationale=("Attack tools are often dropped and run from world-writable temporary folders. "
               "Check who created the file, its hash and what it connects to."),
    condition={"all": [PROCESS, {"field": "fields.process.executable", "op": "startswith",
                                 "value": ["/tmp/", "/var/tmp/", "/dev/shm/"]}]},
    mitre=("T1204.002", "T1036"),
)

PROC_ENCODED_PAYLOAD = DetectionRule(
    rule_id="drl_sentinel_proc_encoded_payload", version=1, enabled=True, alert_severity="medium",
    title="Encoded payload run",
    description="A command decodes base64 content and passes it straight to a shell or interpreter.",
    rationale="Encoding hides commands from casual review and simple filters. Decode the content and review it.",
    condition={"all": [PROCESS, {"field": "fields.process.command_line", "op": "matches", "value": [
        r"base64\s+(-d|--decode)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b",
        r"base64\s+(-d|--decode)\b[^|;]*\|\s*(python[23]?|perl|ruby)\b"]}]},
    mitre=("T1140", "T1027"),
)

IAM_IDENTITY_FILE_CHANGED = DetectionRule(
    rule_id="drl_sentinel_iam_identity_file_changed", version=1, enabled=True, alert_severity="medium",
    title="Local account or sudo file changed",
    description="/etc/passwd, /etc/shadow, /etc/group or a sudoers file was written.",
    rationale=("New local accounts or sudo rights are a classic persistence step. Confirm the change "
               "was planned (package install, admin change) and review the process and user."),
    condition={"all": [{"field": "payload.category", "op": "eq", "value": "iam"},
                       {"field": "payload.activity", "op": "eq", "value": "identity_file_changed"}]},
    mitre=("T1136.001", "T1098"),
)

AUDIT_CONFIG_CHANGED = DetectionRule(
    rule_id="drl_sentinel_audit_config_changed", version=1, enabled=True, alert_severity="high",
    title="Audit configuration changed",
    description="Audit rules or the audit daemon configuration were changed or removed.",
    rationale=("Disabling or changing auditing is how attackers hide their tracks. Unless this was a "
               "planned change, treat the host as compromised until reviewed."),
    condition={"all": [{"field": "payload.category", "op": "eq", "value": "configuration"},
                       {"field": "payload.activity", "op": "eq", "value": "audit_config_changed"}]},
    mitre=("T1562.012",),
)

CMD = "fields.process.command_line"
# Command line plus anything hidden in an encoding (e.g. PowerShell -EncodedCommand), decoded as text by the engine.
EXPANDED = "fields.process.command_line.expanded"


def _win(rule_id, severity, title, description, rationale, condition, mitre, version=1):
    return DetectionRule(rule_id=rule_id, version=version, enabled=True, alert_severity=severity, title=title,
                         description=description, rationale=rationale, condition=condition, mitre=mitre)


WIN_ENCODED_POWERSHELL = _win(
    "drl_sentinel_win_encoded_powershell", "high", "Encoded PowerShell command",
    "PowerShell was started with a base64-encoded command (-EncodedCommand / -enc / -e).",
    "Encoding hides what PowerShell runs; legitimate tools rarely need it. Decode the text (it is UTF-16 base64) "
    "and check the parent program.",
    {"all": [{"field": CMD, "op": "matches", "value": [
        r"\b(powershell|pwsh)(\.exe)?\b.*\s[-/](e|ec|en[a-z]*)\s+[a-z0-9+/=]{16,}"]}]},
    ("T1059.001", "T1027"))

WIN_DOWNLOAD_CRADLE = _win(
    "drl_sentinel_win_download_cradle", "high", "PowerShell download and run",
    "A command downloads content with PowerShell and runs it straight away (IEX / Invoke-Expression).",
    "A download cradle runs remote code without writing a file. Fetch the URL safely and look for the next stage.",
    {"all": [{"field": EXPANDED, "op": "matches", "value": [
                 r"downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|"
                 r"net\.webclient|start-bitstransfer"]},
             {"field": EXPANDED, "op": "matches", "value": [r"\biex\b|invoke-expression|\|\s*&\s*\("]}]},
    ("T1105", "T1059.001"), version=2)

WIN_LOLBIN_DOWNLOAD = _win(
    "drl_sentinel_win_lolbin_download", "high", "Windows tool misused to download or run code",
    "certutil, bitsadmin, mshta, regsvr32 or rundll32 was used to fetch or run remote or script content.",
    "Attackers use signed Windows tools to slip past allow-lists. Check the URL or script and the file written.",
    {"all": [PROCESS, {"field": EXPANDED, "op": "matches", "value": [
        r"\bcertutil(\.exe)?\b.*\s[-/](urlcache|verifyctl|decode)\b",
        r"\bbitsadmin(\.exe)?\b.*\s/transfer\b",
        r"\bmshta(\.exe)?\b.*(https?://|javascript:|vbscript:)",
        r"\bregsvr32(\.exe)?\b.*/i:\s*https?://",
        r"\brundll32(\.exe)?\b.*javascript:"]}]},
    ("T1105", "T1218"), version=2)

WIN_CREDENTIAL_DUMP = _win(
    "drl_sentinel_win_credential_dump", "critical", "Credential dumping (LSASS)",
    "A command dumps the memory of LSASS or runs a known credential-theft tool.",
    "LSASS memory holds passwords and hashes of everyone signed in. Treat as an active compromise: isolate the "
    "host and reset the credentials of accounts used on it.",
    {"all": [{"field": EXPANDED, "op": "matches", "value": [
        r"comsvcs(\.dll)?[\s,]+#?(minidump|24)\b", r"\bprocdump(64)?(\.exe)?\b.*\blsass",
        r"sekurlsa::|lsadump::|\bmimikatz\b", r"\blsass(\.exe)?\.dmp\b",
        r"\breg(\.exe)?\s+save\s+hklm\\(sam|security)\b"]}]},
    ("T1003.001", "T1003.002"), version=2)

WIN_INHIBIT_RECOVERY = _win(
    "drl_sentinel_win_inhibit_recovery", "critical", "Backups or recovery deleted",
    "Shadow copies, the backup catalog or Windows recovery were deleted or switched off.",
    "This is a classic step right before ransomware encrypts files. Isolate the host immediately.",
    {"all": [{"field": EXPANDED, "op": "matches", "value": [
        r"\bvssadmin(\.exe)?\s+delete\s+shadows", r"\bwmic(\.exe)?\b.*\bshadowcopy\b.*\bdelete\b",
        r"\bwbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)", r"\bbcdedit(\.exe)?\b.*recoveryenabled\s+no",
        r"win32_shadowcopy.*\bdelete\b"]}]},
    ("T1490",), version=2)

WIN_OFFICE_SPAWNS_SHELL = _win(
    "drl_sentinel_win_office_spawns_shell", "high", "Office document started a shell",
    "Word, Excel, PowerPoint, Outlook or OneNote started a command shell or script host.",
    "Office programs do not normally start shells; this is how malicious documents (macros) run their payload. "
    "Find the document that was open and where it came from.",
    {"all": [PROCESS,
             {"field": "fields.process.parent.name", "op": "matches", "value": [r"^(winword|excel|powerpnt|outlook|onenote|mspub|visio)\.exe$"]},
             {"field": "fields.process.name", "op": "matches", "value": [
                 r"^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec)\.exe$"]}]},
    ("T1566.001", "T1204.002"))

WIN_EXEC_FROM_PUBLIC_FOLDER = _win(
    "drl_sentinel_win_exec_from_public_folder", "medium", "Program run from a shared or temporary Windows folder",
    "A program was started from C:\\Users\\Public, C:\\Windows\\Temp, C:\\PerfLogs, the root of C:\\ProgramData or the recycle bin.",
    "These folders are writable by everyone and are favourite drop locations for attack tools. Check the file's "
    "hash, signer and network activity.",
    {"all": [PROCESS, {"field": "fields.process.executable", "op": "matches", "value": [
        r"^[a-z]:\\(users\\public|windows\\temp|perflogs|\$recycle\.bin)\\", r"^[a-z]:\\programdata\\[^\\]+$"]}]},
    ("T1204.002", "T1036"))

WIN_LOG_CLEARED = _win(
    "drl_sentinel_win_log_cleared", "high", "Windows event log cleared",
    "The Security or System event log was cleared, or a command to clear an event log was run.",
    "Clearing logs destroys the evidence of what happened before. Unless planned, treat the host as compromised.",
    {"any": [{"field": "payload.activity", "op": "eq", "value": "audit_log_cleared"},
             {"field": EXPANDED, "op": "matches", "value": [r"\bwevtutil(\.exe)?\s+(cl|clear-log)\b", r"\bclear-eventlog\b"]}]},
    ("T1070.001",), version=2)

WIN_SERVICE_INSTALLED = _win(
    "drl_sentinel_win_service_installed", "medium", "New Windows service installed",
    "A new service was installed (System event 7045).",
    "Services run automatically, often as SYSTEM, so attackers use them for persistence and to run tools "
    "remotely (PsExec). Check the service's program and who installed it.",
    {"all": [{"field": "payload.activity", "op": "eq", "value": "service_installed"}]},
    ("T1543.003", "T1569.002"))

WIN_SCHEDULED_TASK = _win(
    "drl_sentinel_win_scheduled_task_created", "low", "Scheduled task created",
    "A scheduled task was created (Security event 4698).",
    "Scheduled tasks are a common persistence method. Review the command the task runs and who created it.",
    {"all": [{"field": "payload.activity", "op": "eq", "value": "scheduled_task_created"}]},
    ("T1053.005",))

WIN_ACCOUNT_CREATED = _win(
    "drl_sentinel_win_account_created", "medium", "Windows account created",
    "A new local or domain account was created (Security event 4720).",
    "New accounts are a persistence method. Confirm the account was requested and by whom.",
    {"all": [{"field": "payload.activity", "op": "eq", "value": "account_created"}]},
    ("T1136.001", "T1136.002"))

WIN_DEFENDER_DETECTION = _win(
    "drl_sentinel_win_defender_detection", "high", "Antivirus detected a threat",
    "Microsoft Defender detected malware or a malicious command (event 1116).",
    "Even when Defender blocked it, something on this machine tried to run or save malicious content. Find out "
    "how it got there (download, e-mail, a user's command) and whether anything else ran around the same time.",
    {"all": [{"field": "payload.category", "op": "eq", "value": "malware"},
             {"field": "payload.activity", "op": "eq", "value": "malware_detected"}]},
    ("T1204", "T1105"))

# --- Detection content closing ATT&CK gaps (H4 part 2c): command-line rules for Linux and Windows ---------------
# They read the expanded command line, so a command hidden in PowerShell -EncodedCommand is also caught.
def _content(rule_id, severity, title, description, rationale, patterns, mitre, extra=()):
    return DetectionRule(rule_id=rule_id, version=1, enabled=True, alert_severity=severity, title=title,
                         description=description, rationale=rationale, mitre=mitre,
                         condition={"all": [*extra, {"field": EXPANDED, "op": "matches", "value": list(patterns)}]})


CONTENT_RECON = _content(
    "drl_sentinel_recon_commands", "low", "Reconnaissance commands",
    "Commands attackers use right after getting in to learn who they are and what the network looks like "
    "(whoami /priv, net group \"domain admins\" /domain, nltest, AdFind, BloodHound/SharpHound ...).",
    "Admins run some of these too; on an ordinary user's machine, or right after a suspicious login, they mean "
    "someone is mapping the environment. Check who ran them and what came next.",
    (r"\bwhoami(\.exe)?\s+/(all|priv|groups)\b",
     r"\bnet1?(\.exe)?\s+(user|group|localgroup|accounts)\b.*\s/domain\b",
     r"\bnet1?(\.exe)?\s+(group|localgroup)\s+\"?(domain admins|enterprise admins|administrators)\b",
     r"\bnltest(\.exe)?\b.*/(dclist|domain_trusts|dsgetdc)", r"\bdsquery(\.exe)?\s+(user|computer|group)\b",
     r"\b(adfind|sharphound|bloodhound|seatbelt)(\.exe|\.ps1)?\b", r"\bget-ad(user|computer|groupmember|group)\b",
     r"\bnet1?(\.exe)?\s+view\s+/(all|domain)\b"),
    ("T1087", "T1082", "T1018", "T1069"))

CONTENT_ARCHIVE = _content(
    "drl_sentinel_archive_with_password", "medium", "Password-protected archive created",
    "An archive was created with a password (7-Zip -p, RAR -hp, zip -P / -e): a common way to stage data for theft.",
    "Encrypting an archive hides what is inside from inspection on the way out. Check which files went in and "
    "whether an upload followed.",
    (r"\b7z[a-z]?(\.exe)?\s+a\b.*\s-p\S*", r"\brar(\.exe)?\s+a\b.*\s-hp", r"\bzip\b.*\s(-P\s+\S+|-e\b|--encrypt\b)"),
    ("T1560.001",))

CONTENT_EXFIL = _content(
    "drl_sentinel_exfil_tool", "medium", "Upload to cloud storage or file-sharing site",
    "A command uploads files to cloud storage or a file-sharing service (rclone copy/sync, MEGAcmd, curl upload, "
    "transfer.sh-style services).",
    "Ransomware gangs steal data before encrypting it, usually with rclone or similar tools. Check the destination "
    "and the amount of data sent.",
    (r"\brclone(\.exe)?\s+(copy|sync|move|copyto)\b", r"\bmega-(put|sync)\b|\bmegacmd\b",
     r"\bcurl(\.exe)?\b.*\s(-T|--upload-file)\s", r"\bcurl(\.exe)?\b.*\s(-F|--form)\s+['\"]?\w+=@",
     r"transfer\.sh|file\.io|anonfiles|gofile\.io|temp\.sh"),
    ("T1567.002", "T1048"))

CONTENT_SECURITY_STOP = _content(
    "drl_sentinel_security_tool_stopped", "high", "Security tool or logging stopped",
    "A command stops or disables antivirus, Sysmon, the event log, audit logging or the firewall.",
    "Attackers switch off the defences before the main attack (ransomware does this routinely). Unless this was "
    "planned maintenance, treat the machine as compromised.",
    (r"\b(net1?|sc)(\.exe)?\s+(stop|config)\s+\"?(windefend|sense|wdnissvc|wscsvc|mpssvc|sysmon64|sysmon|eventlog)\b",
     r"\bstop-service\b.*\b(windefend|sense|sysmon64|sysmon|eventlog|mpssvc)\b",
     r"\bset-mppreference\b.*-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)\s+\$?(true|1)\b",
     r"\bsystemctl\s+(stop|disable|mask)\s+(auditd|suricata|sentinel-suricata|apparmor|ufw|firewalld|rsyslog|systemd-journald)\b",
     r"\bservice\s+(auditd|rsyslog|ufw|suricata)\s+stop\b", r"\bauditctl\s+-e\s*0\b", r"\bufw\s+disable\b",
     r"\bnetsh(\.exe)?\s+advfirewall\s+set\s+\S+\s+state\s+off\b"),
    ("T1489", "T1562.001"))

CONTENT_DESTRUCTION = _content(
    "drl_sentinel_data_destruction", "high", "Data destruction command",
    "A command wipes free space, securely deletes files or overwrites a disk (cipher /w, sdelete, shred, "
    "rm -rf /, dd onto a disk).",
    "These commands destroy data beyond recovery and also destroy evidence. Stop the machine from doing more damage "
    "and check backups.",
    (r"\bcipher(\.exe)?\s+/w:", r"\bsdelete(64)?(\.exe)?\b", r"\bshred\b.*\s/(dev/|home|etc|var|srv)",
     r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(--no-preserve-root\s+)?/(\s|$|\*)",
     r"\bdd\b.*\bif=/dev/(zero|urandom|random)\b.*\bof=/dev/(sd|nvme|vd|xvd|hd)"),
    ("T1485",))

CONTENT_AUTOSTART = _content(
    "drl_sentinel_autostart_created", "medium", "Autostart entry created from the command line",
    "A command adds a program that starts automatically: Windows Run keys, cron jobs, or a systemd unit.",
    "Autostart entries are how attackers survive a reboot. Check what the entry runs and who created it.",
    (r"\breg(\.exe)?\s+add\s+\"?hk(cu|lm|ey_current_user|ey_local_machine)\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\run(once)?\b",
     r"\bnew-itemproperty\b.*\\currentversion\\run(once)?\b", r"\|\s*crontab\s+-(\s|$)", r">>?\s*/etc/cron",
     r">>?\s*/var/spool/cron", r">\s*/etc/systemd/system/\S+\.(service|timer)\b",
     r"\bsystemctl\s+enable\b.*(/tmp/|/dev/shm/|/var/tmp/)"),
    ("T1547.001", "T1053.003", "T1543.002"))

CONTENT_WEBSHELL = DetectionRule(
    rule_id="drl_sentinel_webshell_spawn", version=1, enabled=True, alert_severity="high",
    title="Web server started a shell (possible web shell)",
    description="A web server process (IIS w3wp, Apache, nginx, PHP-FPM, Tomcat) started a command shell or tool.",
    rationale=("Web servers serve pages; they do not normally run shells. This is how a web shell or an exploited "
               "web application runs the attacker's commands. Check the web logs for the request just before."),
    condition={"all": [PROCESS,
                       {"field": "fields.process.parent.name", "op": "matches",
                        "value": [r"^(w3wp|httpd|apache2?|nginx|php-fpm[0-9.]*|php-cgi|tomcat\d*|catalina)(\.exe)?$"]},
                       {"field": "fields.process.name", "op": "matches",
                        "value": [r"^(cmd|powershell|pwsh|sh|bash|dash|zsh|whoami|net1?|certutil|curl|wget|nc|ncat|python3?|perl)(\.exe)?$"]}]},
    mitre=("T1505.003", "T1190"),
)

CONTENT_CRED_THEFT = _content(
    "drl_sentinel_credential_theft", "high", "Password or credential theft",
    "A command reads the Linux password hashes, runs a credential-stealing tool, or copies stored browser and "
    "Windows passwords (LaZagne, mimipenguin, unshadow, findstr password, browser Login Data, vaultcmd).",
    "Stolen passwords let attackers log in as real users. Reset the affected accounts and check where else they "
    "were used.",
    (r"\b(cat|less|more|head|tail|cp|base64|strings|grep)\b[^|;]*\s/etc/(shadow|gshadow)\b", r"\bunshadow\b",
     r"\b(mimipenguin|lazagne)(\.exe|\.py|\.sh)?\b", r"\bfindstr(\.exe)?\b.*\bpassword\b",
     r"\\(google\\chrome|microsoft\\edge|bravesoftware\\brave-browser)\\user data\\[^\"']*login data",
     r"\bvaultcmd(\.exe)?\s+/list(creds)?\b"),
    ("T1003.008", "T1555"))

CONTENT_KERBEROS = _content(
    "drl_sentinel_kerberos_attack", "high", "Kerberos ticket attack (Kerberoasting / AS-REP roasting)",
    "A command requests service tickets or roastable accounts to crack their passwords offline (Rubeus, "
    "Invoke-Kerberoast, GetUserSPNs, GetNPUsers, setspn -Q */*).",
    "Kerberoasting needs only a normal domain account and gives the attacker service-account password hashes. "
    "Check the account that ran it and rotate service-account passwords.",
    (r"\brubeus(\.exe)?\b.*\b(kerberoast|asreproast|dump|tgtdeleg|s4u|asktgs)\b", r"\binvoke-kerberoast\b",
     r"\bget(user)?spns(\.py)?\b|\bgetuserspns\b", r"\bgetnpusers(\.py)?\b", r"\bsetspn(\.exe)?\s+-[qt]\s+\*/\*"),
    ("T1558.003", "T1558.004"))

CONTENT_PRIVESC_ENUM = _content(
    "drl_sentinel_privesc_enumeration", "medium", "Privilege-escalation hunting",
    "A command or script searches for ways to become administrator/root (SUID files, capabilities, sudo rights, "
    "linPEAS, winPEAS, PowerUp, pspy).",
    "Attackers with a normal account look for misconfigurations to become root/administrator. Check the account "
    "and whether a privilege change followed.",
    (r"\bfind\s+/\s+.*-perm\s+-?[/+]?(4000|2000|6000|u=s|g=s)\b", r"\bgetcap\s+-r\s+/",
     r"\b(linpeas|linenum|linux-exploit-suggester|lse|pspy\d*|winpeas\w*|powerup|privesccheck|sharpup)(\.sh|\.ps1|\.exe)?\b",
     r"\bsudo\s+-l\b"),
    ("T1548", "T1083"))

CONTENT_TUNNEL = _content(
    "drl_sentinel_tunnel", "medium", "Network tunnel opened",
    "A command opens a tunnel that exposes internal services or hides traffic (ssh -R / -D, chisel, ngrok, frp, "
    "ligolo, plink -R).",
    "Tunnels let attackers reach inside the network from outside and slip past firewalls. Check where the tunnel "
    "goes and who opened it.",
    (r"\bssh\b.*\s-[a-zA-Z]*[RD]\s*(\d|\S+:\d)", r"\bchisel(\.exe)?\s+(client|server)\b", r"\bngrok(\.exe)?\s+(tcp|http|tls)\b",
     r"\bfrpc(\.exe)?\b", r"\bligolo(-ng)?\b", r"\bplink(\.exe)?\b.*\s-R\s"),
    ("T1572",))

CONTENT_WMI_EXEC = _content(
    "drl_sentinel_wmi_process_create", "medium", "Process started through WMI",
    "A command starts a process through WMI (wmic process call create, wmic /node:, Invoke-WmiMethod / "
    "Invoke-CimMethod Win32_Process).",
    "WMI is a favourite way to run commands, locally or on other machines, without leaving a normal process tree. "
    "Check the command that was started and the target machine.",
    (r"\bwmic(\.exe)?\b.*\bprocess\s+call\s+create\b", r"\bwmic(\.exe)?\s+/node:",
     r"\binvoke-wmimethod\b.*\bwin32_process\b", r"\binvoke-cimmethod\b.*\bwin32_process\b"),
    ("T1047",))

CONTENT_ALT_CREDS = DetectionRule(
    rule_id="drl_sentinel_alternate_credentials_logon", version=1, enabled=True, alert_severity="medium",
    title="Logon with alternate credentials (new credentials / pass-the-hash pattern)",
    description="A Windows logon of type 9 (new credentials), as made by runas /netonly - and by pass-the-hash tools.",
    rationale=("Type 9 logons let a program use other credentials on the network while staying the same locally. "
               "Admins use runas /netonly; attackers use the same mechanism to pass stolen password hashes. Check "
               "the program and the account."),
    condition={"all": [{"field": "payload.category", "op": "eq", "value": "authentication"},
                       {"field": "payload.outcome", "op": "eq", "value": "success"},
                       {"field": "fields.winlog.logon.type", "op": "eq", "value": 9}]},
    mitre=("T1550.002",),
)

CONTENT_RULES = (CONTENT_RECON, CONTENT_ARCHIVE, CONTENT_EXFIL, CONTENT_SECURITY_STOP, CONTENT_DESTRUCTION,
                 CONTENT_AUTOSTART, CONTENT_WEBSHELL, CONTENT_CRED_THEFT, CONTENT_KERBEROS, CONTENT_PRIVESC_ENUM,
                 CONTENT_TUNNEL, CONTENT_WMI_EXEC, CONTENT_ALT_CREDS)

WINDOWS_RULES = (WIN_ENCODED_POWERSHELL, WIN_DOWNLOAD_CRADLE, WIN_LOLBIN_DOWNLOAD, WIN_CREDENTIAL_DUMP,
                 WIN_INHIBIT_RECOVERY, WIN_OFFICE_SPAWNS_SHELL, WIN_EXEC_FROM_PUBLIC_FOLDER, WIN_LOG_CLEARED,
                 WIN_SERVICE_INSTALLED, WIN_SCHEDULED_TASK, WIN_ACCOUNT_CREATED, WIN_DEFENDER_DETECTION)


# --- Network Security (Suricata sensor) ------------------------------------------------------------
NETWORK = {"field": "payload.category", "op": "eq", "value": "network"}
IDS_ALERT = {"field": "payload.activity", "op": "eq", "value": "ids_alert"}


def _ids_rule(level, severity, title, description):
    return DetectionRule(
        rule_id=f"drl_sentinel_net_ids_{level}", version=1, enabled=True, alert_severity=severity, title=title,
        description=description,
        rationale=("The network sensor matched an attack signature (Emerging Threats Open) on traffic in your network. "
                   "Key facts show the signature, both ends of the connection and the MITRE technique from the rule. "
                   "Check whether the target answered and what the source did next."),
        condition={"all": [NETWORK, IDS_ALERT, {"field": "fields.ids.severity", "op": "eq",
                                                "value": {"high": 1, "medium": 2, "low": 3}[level]}]})


NET_IDS_HIGH = _ids_rule("high", "high", "Network attack signature (severe)",
                         "Suricata severity 1 signature: exploitation attempts, malware and command-and-control traffic.")
NET_IDS_MEDIUM = _ids_rule("medium", "medium", "Network attack signature",
                           "Suricata severity 2 signature: attack tools, reconnaissance and suspicious responses.")
NET_IDS_LOW = _ids_rule("low", "low", "Network signature (informational)",
                        "Suricata severity 3 signature: policy and informational matches; tune or disable if noisy.")

NET_PORT_SCAN = DetectionRule(
    rule_id="drl_sentinel_net_port_scan", version=1, enabled=True, alert_severity="medium",
    title="Port scan or host sweep",
    description="One source probed many ports, or many internal hosts, within a minute (summarised by the network sensor).",
    rationale=("Scanning is how attackers map a network before attacking it. From inside your network it can mean a "
               "compromised machine. Check the source, which ports answered, and what it connected to afterwards."),
    condition={"all": [NETWORK, {"field": "payload.activity", "op": "eq", "value": "port_scan"}]},
    mitre=("T1046",),
)

NET_BEACONING = DetectionRule(
    rule_id="drl_sentinel_net_beaconing", version=1, enabled=True, alert_severity="medium",
    title="Possible beaconing (regular call-home)",
    description="An internal machine connected to the same outside address and port at very regular intervals.",
    rationale=("Malware often 'calls home' to its command server on a fixed timer. Some legitimate software does "
               "too (updaters, telemetry): check the destination's name and reputation and which program on the "
               "machine opens these connections (Windows: Sysmon network events)."),
    condition={"all": [NETWORK, {"field": "payload.activity", "op": "eq", "value": "beacon_suspected"}]},
    mitre=("T1071", "T1573"),
)

NETWORK_RULES = (NET_IDS_HIGH, NET_IDS_MEDIUM, NET_IDS_LOW, NET_PORT_SCAN, NET_BEACONING)

RULES = (AUTH_LOGIN_FAILURE, GENERIC_HIGH_SEVERITY, OUTCOME_UNKNOWN, EVENT_TIME_UNAVAILABLE,
         PRIVILEGED_ROLE_GRANTED, MFA_OR_CREDENTIAL_REMOVED, PROC_REVERSE_SHELL, PROC_DOWNLOAD_EXECUTE,
         PROC_EXEC_FROM_TEMP, PROC_ENCODED_PAYLOAD, IAM_IDENTITY_FILE_CHANGED, AUDIT_CONFIG_CHANGED) + WINDOWS_RULES + NETWORK_RULES + CONTENT_RULES

_RULE_IDS = set()


def _catalog():
    for rule in RULES:
        _validate_rule(rule)
        if rule.rule_id in _RULE_IDS:
            raise ValueError(f"duplicate rule_id: {rule.rule_id}")
        _RULE_IDS.add(rule.rule_id)


_catalog()


def _load_sigma_rules():
    """Imported Sigma rules (tools/detections/sigma_import.py), validated like the built-in rules."""
    import json
    from pathlib import Path
    path = Path(__file__).with_name("content") / "sigma_rules.json"
    if not path.exists():
        return ()
    content = json.loads(path.read_text(encoding="utf-8"))
    if content.get("format") != "sentinel-sigma-content/1":
        raise ValueError("unknown Sigma content format")
    rules = tuple(DetectionRule(enabled=True, **{**item, "mitre": tuple(item.get("mitre") or ())})
                  for item in content["rules"])
    for rule in rules:
        _validate_rule(rule)
    return rules


SIGMA_RULES = _load_sigma_rules()
RULES = RULES + SIGMA_RULES

# Platform default alert grouping: a repeat hit of the same rule with the same values inside the window joins the
# open alert (its evidence is linked) instead of opening a new one. A tenant's own suppression setting replaces it.
_HOST_USER = ("host.name", "user.name")
DEFAULT_GROUPING = {
    **{rule.rule_id: (_HOST_USER, 300) for rule in (PROC_REVERSE_SHELL, PROC_DOWNLOAD_EXECUTE, PROC_EXEC_FROM_TEMP,
                                                     PROC_ENCODED_PAYLOAD, IAM_IDENTITY_FILE_CHANGED, AUDIT_CONFIG_CHANGED)},
    **{rule.rule_id: (_HOST_USER, 300) for rule in WINDOWS_RULES},
    **{rule.rule_id: (_HOST_USER, 300) for rule in CONTENT_RULES},
    **{rule.rule_id: (_HOST_USER, 300) for rule in SIGMA_RULES},
    WIN_DEFENDER_DETECTION.rule_id: (("host.name", "threat.name"), 3600),
    WIN_SCHEDULED_TASK.rule_id: (("host.name", "task.name"), 600),
    NET_IDS_HIGH.rule_id: (("source.ip", "destination.ip", "ids.signature_id"), 600),
    NET_IDS_MEDIUM.rule_id: (("source.ip", "destination.ip", "ids.signature_id"), 600),
    NET_IDS_LOW.rule_id: (("source.ip", "destination.ip", "ids.signature_id"), 600),
    "drl_sentinel_auth_success_after_failures": (("source.ip", "user.name", "ssh.user"), 900),
    "drl_sentinel_seq_guessed_login_then_activity": (_HOST_USER, 3600),
}


def enabled_rules():
    """Deterministic, import-order-stable list of enabled rules."""
    return tuple(rule for rule in RULES if rule.enabled)


def all_rules():
    """Single-event rules plus behavior (multi-event) rules, for catalog lookups."""
    from backend.detections.behavior import BEHAVIOR_RULES
    from backend.detections.intel import THREAT_INTEL_MATCH
    from backend.detections.sequence import SEQUENCE_RULES
    return RULES + tuple(rule for rule, _spec in BEHAVIOR_RULES) + (THREAT_INTEL_MATCH,) + SEQUENCE_RULES


def find_rule(rule_id, version=None):
    for rule in all_rules():
        if rule.rule_id == rule_id and version in (None, rule.version):
            return rule
    return None
