#!/usr/bin/env python3
"""Linux auditd collector: process starts, sudo use, identity-file changes, audit tampering (H3.1).

Reads /var/log/audit/audit.log (readable by the adm group after tools/ops/auditd_setup.sh),
joins the records of one audit event (same timestamp and serial), normalizes them and sends
them through signed ingestion (same signing and retry rules as the SSH collector).

Events sent:
  process_started        execve by a real user (auid >= 1000): process, command line, parent,
                         user, effective user, working directory, terminal, session
  sudo_command           sudo runs a command (USER_CMD), with the command line and result
  sudo_authentication / su_authentication   sudo or su password check (USER_AUTH)
  identity_file_changed  write to /etc/passwd, /etc/shadow, /etc/group or /etc/sudoers*
  audit_config_changed   audit rules changed (CONFIG_CHANGE) or a file under /etc/audit/ written

A cursor (log inode + byte offset) in a private state file survives restarts and log
rotation (the rest of the rotated file is read first), and the API de-duplicates by the
event's host + audit timestamp + serial.

  backend/.venv/bin/python tools/collector/auditd_collector.py --tenant tenant_default \\
      --key-id wlk_... --private-key-file ~/.config/sentinel-ai/auditd-collector.key --follow
Testing: --input-file audit.log (reads that file once; no cursor).
"""
from __future__ import annotations

import argparse
import json
import os
import pwd
import re
import shlex
import socket
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ssh_collector import Sender  # shared signing + retry logic

LOG = "/var/log/audit/audit.log"
_HEADER = re.compile(r"^type=(?P<type>[A-Z_]+) msg=audit\((?P<ts>\d+\.\d+):(?P<serial>\d+)\):\s?(?P<body>.*)$")
_PAIR = re.compile(r"""(\w+)=("(?:[^"\\]|\\.)*"|'[^']*'|[^\s]+)""")
EXEC_SYSCALLS = {"59", "322", "execve", "execveat"}
IDENTITY_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers")
# Known developer-tool polling that would otherwise flood the event list. Each entry must match the
# whole command line (and, where given, the parent's), so look-alike commands are still reported.
_VSCODE = r"/(?:home/[^/\s]+|root)/\.vscode-server/bin/[0-9a-f]{40}/out/vs/base/node/(?:cpuUsage|ps)\.sh"
NOISE = (
    # VS Code remote terminal host: sh -c "<cpuUsage.sh> <pid>" -> bash cpuUsage.sh <pid> -> cat /proc/<pid>/stat
    (re.compile(r"(?:/bin/|/usr/bin/)?(?:ba|da)?sh (?:-c )?'?\"?" + _VSCODE + r"\"?(?: \d+)*'?"), None),
    (re.compile(r"cat /proc/\d+/stat"), re.compile(r"(?:/bin/|/usr/bin/)?bash " + _VSCODE + r"(?: \d+)*")),
)
QUOTED = "__quoted__"
ENOENT = "-2"  # failed exec "no such file": PATH lookups by shells and tools, pure noise


def _identity_file(path):
    return path in IDENTITY_FILES or path.startswith("/etc/sudoers.d/")
UNSET_AUID = "4294967295"
MAX_TEXT = 2000


def _value(raw):
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1]
    return raw


def parse_fields(body):
    """Fields of one record. Userspace records nest a msg='...' part; enriched names follow \\x1d."""
    raw, _, enriched = body.partition("\x1d")
    fields = {}
    quoted = set()
    for key, value in _PAIR.findall(raw):
        if value[:1] in ('"', "'"):
            quoted.add(key)
        value = _value(value)
        if key == "msg":
            inner = parse_fields(value)
            quoted |= inner.pop(QUOTED, set())
            fields.update(inner)
        else:
            fields[key] = value
    fields[QUOTED] = quoted  # auditd quotes plain text and hex-encodes the rest
    for key, value in _PAIR.findall(enriched):
        fields["_" + key] = _value(value)  # interpreted values, e.g. _AUID="ubuntu"
    return fields


def text_field(fields, key):
    """A text field as written: quoted values are plain text, unquoted ones are hex-encoded."""
    value = fields.get(key, "")
    return value if key in fields.get(QUOTED, ()) else unhex(value)


def unhex(value):
    """auditd hex-encodes values containing spaces or special characters."""
    if value and len(value) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", value):
        try:
            return bytes.fromhex(value).replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except ValueError:
            return value
    return value


def _clean(text, limit=MAX_TEXT):
    text = "".join(ch if ch >= " " or ch == "\t" else " " for ch in str(text))
    return text[:limit]


def _user(uid, interpreted=None):
    if interpreted and interpreted not in ("unset", "?"):
        return interpreted
    if uid in (None, "", UNSET_AUID, "-1"):
        return None
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError):
        return str(uid)


class Processes:
    """Recent process starts by pid, to describe a new process's parent."""

    def __init__(self, live, limit=20000):
        self.live, self.limit, self.items = live, limit, OrderedDict()

    def remember(self, pid, info):
        self.items[pid] = info
        self.items.move_to_end(pid)
        while len(self.items) > self.limit:
            self.items.popitem(last=False)

    def parent(self, ppid):
        if ppid in self.items:
            return self.items[ppid]
        if not self.live or not str(ppid).isdigit():
            return None
        try:  # live collection: the parent usually still runs
            name = Path(f"/proc/{ppid}/comm").read_text().strip()
            cmdline = Path(f"/proc/{ppid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            return {"name": name, "command_line": _clean(cmdline), "executable": None}
        except OSError:
            return None


def _body(host, ts, serial, payload):
    when = datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return {"schema_version": "1.0.0", "idempotency_key": f"auditd-{host}-{ts}-{serial}",
            "source_event_id": f"{ts}:{serial}", "event_time": when, "time_quality": "source",
            "source_payload": payload}


def _display_quote(arg):
    """Quote an argument the way a person would type it (readable for analysts; rules match substrings)."""
    if arg and not any(ch.isspace() for ch in arg):
        return arg
    if "'" not in arg:
        return f"'{arg}'"
    if '"' not in arg:
        return f'"{arg}"'
    return shlex.quote(arg)


def build_event(records, host, processes):
    """Normalized submission for one audit event (list of (type, fields)), or None."""
    by_type = {}
    for kind, fields in records:
        by_type.setdefault(kind, []).append(fields)
    ts, serial = records[0][1]["_ts"], records[0][1]["_serial"]
    base = {"host.name": host}

    if "CONFIG_CHANGE" in by_type:
        f = by_type["CONFIG_CHANGE"][0]
        user = _user(f.get("auid"), f.get("_AUID"))
        op = f.get("op") or "change"
        return _body(host, ts, serial, {
            "category": "configuration", "activity": "audit_config_changed",
            "outcome": "success" if f.get("res", "1") in ("1", "success") else "failure", "severity": "medium",
            "summary": _clean(f"Audit configuration changed ({op}{' ' + f['key'] if f.get('key') else ''}) by {user or 'system'} on {host}", 512),
            "source_fields": {k: v for k, v in {**base, "audit.operation": _clean(op, 64),
                                                "audit.key": _clean(f.get("key", ""), 64), "user.name": user}.items()
                              if v not in (None, "")}})

    if "USER_CMD" in by_type:
        f = by_type["USER_CMD"][0]
        user = _user(f.get("auid"), f.get("_AUID"))
        command = _clean(text_field(f, "cmd"))
        ok = f.get("res") == "success"
        fields = {**base, "user.name": user, "process.executable": f.get("exe"), "process.command_line": command,
                  "process.working_directory": _clean(f.get("cwd", ""), 512) or None, "process.tty": f.get("terminal"),
                  "process.pid": int(f["pid"]) if f.get("pid", "").isdigit() else None, "privilege.target_user": "root"}
        return _body(host, ts, serial, {
            "category": "process", "activity": "sudo_command", "outcome": "success" if ok else "failure",
            "severity": "low", "summary": _clean(f"{user} ran with sudo: {command}", 512),
            "source_fields": {k: v for k, v in fields.items() if v not in (None, "")}})

    if "USER_AUTH" in by_type:
        f = by_type["USER_AUTH"][0]
        exe = f.get("exe", "")
        if not exe.endswith(("/sudo", "/su")):
            return None  # SSH and logins already come from the SSH/Keycloak collectors
        user = _user(f.get("auid"), f.get("_AUID")) or f.get("acct")
        ok = f.get("res") == "success"
        tool = exe.rsplit("/", 1)[-1]
        return _body(host, ts, serial, {
            "category": "authentication", "activity": f"{tool}_authentication",
            "outcome": "success" if ok else "failure", "severity": "info" if ok else "low",
            "summary": _clean(f"{tool} authentication {'succeeded' if ok else 'failed'} for {user} on {host}", 512),
            "source_fields": {k: v for k, v in {**base, "user.name": user, "process.executable": exe,
                                                "process.tty": f.get("terminal")}.items() if v not in (None, "")}})

    syscall = (by_type.get("SYSCALL") or [None])[0]
    if syscall is None:
        return None
    auid = syscall.get("auid")
    user = _user(auid, syscall.get("_AUID"))
    paths = [p.get("name", "") for p in by_type.get("PATH", [])]
    identity = [p for p in paths if _identity_file(p)]
    if syscall.get("key") == "sentinel_identity" or (identity and syscall.get("syscall") not in EXEC_SYSCALLS):
        if not identity:
            return None
        fields = {**base, "user.name": user, "file.path": identity[0], "process.executable": syscall.get("exe"),
                  "process.name": syscall.get("comm"), "process.pid": int(syscall["pid"]) if syscall.get("pid", "").isdigit() else None}
        return _body(host, ts, serial, {
            "category": "iam", "activity": "identity_file_changed",
            "outcome": "success" if syscall.get("success") == "yes" else "failure", "severity": "medium",
            "summary": _clean(f"{identity[0]} written by {syscall.get('comm', '?')} ({user or 'system'}) on {host}", 512),
            "source_fields": {k: v for k, v in fields.items() if v not in (None, "")}})

    if syscall.get("key") == "sentinel_audit_config" and syscall.get("syscall") not in EXEC_SYSCALLS:
        path = next((p for p in paths if p.startswith("/etc/audit/")), paths[0] if paths else "/etc/audit")
        return _body(host, ts, serial, {
            "category": "configuration", "activity": "audit_config_changed",
            "outcome": "success" if syscall.get("success") == "yes" else "failure", "severity": "medium",
            "summary": _clean(f"Audit configuration file {path} written by {syscall.get('comm', '?')} ({user or 'system'}) on {host}", 512),
            "source_fields": {k: v for k, v in {**base, "user.name": user, "file.path": _clean(path, 512),
                                                "process.executable": syscall.get("exe"),
                                                "process.name": syscall.get("comm")}.items() if v not in (None, "")}})

    if syscall.get("syscall") not in EXEC_SYSCALLS or auid in (None, UNSET_AUID, "-1"):
        return None
    if syscall.get("success") == "no" and syscall.get("exit") == ENOENT:
        return None
    execve = (by_type.get("EXECVE") or [{}])[0]
    argc = int(execve.get("argc", "0")) if str(execve.get("argc", "0")).isdigit() else 0
    args = [text_field(execve, f"a{i}") for i in range(min(argc, 64))]
    command = " ".join(_display_quote(a) for a in args) if args else ""
    if not command and by_type.get("PROCTITLE"):
        command = text_field(by_type["PROCTITLE"][0], "proctitle")
    command = _clean(command)
    exe = syscall.get("exe")
    name = syscall.get("comm") or (exe.rsplit("/", 1)[-1] if exe else None)
    pid, ppid = syscall.get("pid"), syscall.get("ppid")
    cwd = (by_type.get("CWD") or [{}])[0].get("cwd")
    parent = processes.parent(ppid)
    if pid:
        processes.remember(pid, {"name": name, "executable": exe, "command_line": command})
    if any(pattern.fullmatch(command) and (parent_pattern is None or
           parent_pattern.fullmatch((parent or {}).get("command_line") or ""))
           for pattern, parent_pattern in NOISE):
        return None
    euid_name = _user(syscall.get("euid"), syscall.get("_EUID"))
    fields = {**base, "user.name": user, "user.id": auid, "user.effective.name": euid_name,
              "process.pid": int(pid) if str(pid).isdigit() else None, "process.name": name,
              "process.executable": exe, "process.command_line": command,
              "process.working_directory": _clean(cwd or "", 512) or None,
              "process.parent.pid": int(ppid) if str(ppid).isdigit() else None,
              "process.parent.name": (parent or {}).get("name"),
              "process.parent.executable": (parent or {}).get("executable"),
              "process.parent.command_line": (parent or {}).get("command_line"),
              "process.tty": syscall.get("tty"), "process.session": syscall.get("ses")}
    escalated = euid_name and user and euid_name != user
    return _body(host, ts, serial, {
        "category": "process", "activity": "process_started",
        "outcome": "success" if syscall.get("success", "yes") == "yes" else "failure", "severity": "info",
        "summary": _clean(f"{user}{' as ' + euid_name if escalated else ''} ran {command or name} on {host}", 512),
        "source_fields": {k: v for k, v in fields.items() if v not in (None, "", "(none)")}})


class Assembler:
    """Joins the records of one audit event.

    Records of one event share (timestamp, serial). Concurrent processes (a shell pipeline) can
    interleave their records, so several events are kept open at once. An event is complete at
    its PROCTITLE record (the last one auditd writes for a syscall), at EOE (when auditd writes
    it - many versions do not), after STALE_LINES further lines without a record of its own, or
    on flush() when the log goes quiet.
    """

    STANDALONE = {"USER_CMD", "USER_AUTH", "CONFIG_CHANGE"}
    STALE_LINES = 64
    MAX_OPEN = 256

    def __init__(self):
        self.open, self.line = OrderedDict(), 0  # key -> [last line seen, records]

    def _pop(self, key):
        entry = self.open.pop(key, None)
        return [entry[1]] if entry and entry[1] else []

    def feed(self, line):
        match = _HEADER.match(line.rstrip("\n"))
        if not match:
            return []
        self.line += 1
        kind, key = match["type"], (match["ts"], match["serial"])
        done = []
        if kind == "EOE":
            done = self._pop(key)
        else:
            fields = parse_fields(match["body"])
            fields["_ts"], fields["_serial"] = key
            if kind in self.STANDALONE:
                done.append([(kind, fields)])
            else:
                entry = self.open.setdefault(key, [self.line, []])
                entry[0] = self.line
                entry[1].append((kind, fields))
                if kind == "PROCTITLE":
                    done.extend(self._pop(key))
        for old in [k for k, (seen, _r) in self.open.items() if self.line - seen > self.STALE_LINES]:
            done.extend(self._pop(old))
        while len(self.open) > self.MAX_OPEN:
            done.extend(self._pop(next(iter(self.open))))
        return done

    def flush(self):
        done = [records for _seen, records in self.open.values() if records]
        self.open.clear()
        return done


def read_state(path):
    try:
        return json.loads(Path(path).read_text())
    except (FileNotFoundError, ValueError):
        return {}


def write_state(path, state):
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


def lines_since(log, state):
    """(lines, new_state): unread lines, including the rest of a rotated file."""
    out = []
    inode, offset = state.get("inode"), state.get("offset", 0)
    current = os.stat(log)
    if inode and inode != current.st_ino:
        rotated = log + ".1"
        if os.path.exists(rotated) and os.stat(rotated).st_ino == inode:
            with open(rotated, encoding="utf-8", errors="replace") as fh:
                fh.seek(offset)
                out.extend(fh.readlines())
        offset = 0
    elif current.st_size < offset:
        offset = 0  # truncated
    with open(log, encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        while True:
            line = fh.readline()
            if not line or not line.endswith("\n"):
                break  # leave a partly written last line for the next read
            out.append(line)
            offset = fh.tell()
    return out, {"inode": current.st_ino, "offset": offset}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default="http://127.0.0.1:8000")
    p.add_argument("--tenant", required=True)
    p.add_argument("--key-id", required=True)
    p.add_argument("--private-key-file", required=True)
    p.add_argument("--log", default=LOG)
    p.add_argument("--host", default=socket.gethostname()[:253])
    p.add_argument("--state-file", default=os.path.expanduser("~/.local/state/sentinel-ai/auditd-collector.json"))
    p.add_argument("--follow", action="store_true")
    p.add_argument("--start-at-end", action="store_true", help="first run: skip existing history")
    p.add_argument("--input-file", help="read this audit log once (testing)")
    args = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", args.tenant):
        raise SystemExit("invalid --tenant")
    sender = Sender(args.api, args.tenant, args.key_id, os.path.expanduser(args.private_key_file))
    processes, assembler = Processes(live=not args.input_file), Assembler()
    counts = {"accepted": 0, "duplicate": 0, "rejected": 0, "skipped": 0}

    def handle(lines, final=False):
        groups = [records for line in lines for records in assembler.feed(line)]
        if final or not lines:
            groups += assembler.flush()  # the log is quiet, so open events are complete
        for records in groups:
            body = build_event(records, args.host, processes)
            if body is None:
                counts["skipped"] += 1
                continue
            outcome, detail = sender.send(body)
            counts[outcome] += 1
            print(f"{outcome:9} {body['source_payload']['summary']}" + (f"  [{detail}]" if outcome == "rejected" else ""),
                  flush=True)
            if outcome == "rejected" and detail.startswith("gave up"):
                raise SystemExit("API unavailable; stopping without advancing the cursor so nothing is lost.")

    print(f"auditd collector started (tenant {args.tenant}, host {args.host})", flush=True)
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
                raise SystemExit(f"cannot read {args.log}: run tools/ops/auditd_setup.sh (adds read access for the adm group)")
            handle(lines, final=not args.follow)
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
