#!/usr/bin/env python3
"""SENTINEL AI SSH login collector (collector-http-v1).

WHAT:  Reads OpenSSH login events from the systemd journal, converts each one
       into a collector-http-v1 event, signs it with the workload's Ed25519 key
       and sends it to SENTINEL AI. Remembers the last journal cursor so events
       are sent once, and resumes after a restart.
WHY:   Real, authenticated telemetry for the SIEM, detection and response flow.
SAFETY: Read-only on the host. The private key is read from a mode-600 file and
        never printed. Retries reuse the same idempotency key and body with a
        fresh nonce and signature, as the contract requires; the server
        deduplicates, so retries can never create duplicate events.

Register the collector once (prints the key ID, writes the private key file). On
PostgreSQL, load the service settings and act as a tenant administrator:
  (set -a; . ./.env; set +a; backend/.venv/bin/python -m backend.events.workloads create \
    --tenant <tenant> --as-user <admin user id> --source-id linux-ssh \
    --source-instance-id "$(hostname)" --connector-id ssh-journal --product openssh \
    --private-key-file ~/.config/sentinel-ai/ssh-collector.key)

Run (first run sends the last 24 hours, then follows new events):
  backend/.venv/bin/python tools/collector/ssh_collector.py --tenant <tenant> \
    --key-id <wlk_...> --private-key-file ~/.config/sentinel-ai/ssh-collector.key --follow
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

IDENTIFIERS = ("sshd", "sshd-session")  # OpenSSH 9.8+ logs authentication from sshd-session
_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
PATTERNS = [
    (re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from " + _IP + r" port (?P<port>\d+)"),
     "success", "low", "SSH login succeeded for {user} from {ip} ({method})"),
    (re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) from " + _IP + r" port (?P<port>\d+)"),
     "failure", "medium", "SSH login failed for {user} from {ip} ({method})"),
    (re.compile(r"^Invalid user (?P<user>\S*) from " + _IP + r"(?: port (?P<port>\d+))?"),
     "failure", "medium", "SSH login attempt for unknown user {user} from {ip}"),
    (re.compile(r"^(?:error: )?maximum authentication attempts exceeded for (?P<invalid>invalid user )?(?P<user>\S*) from "
                + _IP + r" port (?P<port>\d+)"),
     "failure", "high", "SSH maximum authentication attempts exceeded for {user} from {ip}"),
]


def parse_journal_entry(entry):
    """Map one journald JSON entry to a collector-http-v1 body, or None if irrelevant."""
    message = entry.get("MESSAGE")
    if not isinstance(message, str) or entry.get("SYSLOG_IDENTIFIER") not in IDENTIFIERS:
        return None
    for pattern, outcome, severity, summary in PATTERNS:
        match = pattern.search(message)
        if not match:
            continue
        found = match.groupdict()
        user = (found.get("user") or "")[:128] or "(empty)"
        host = str(entry.get("_HOSTNAME") or "unknown")[:253]
        fields = {"ssh.user": user, "source.ip": found["ip"], "host.name": host,
                  "ssh.invalid_user": bool(found.get("invalid")) or message.startswith("Invalid user")}
        if found.get("method"):
            fields["ssh.method"] = found["method"][:64]
        if found.get("port"):
            fields["source.port"] = int(found["port"])
        if str(entry.get("_PID", "")).isdigit():
            fields["process.pid"] = int(entry["_PID"])
        cursor = str(entry.get("__CURSOR") or "")
        stable = hashlib.sha256("\x1f".join((host, cursor, message)).encode("utf-8")).hexdigest()
        body = {
            "schema_version": "1.0.0",
            "idempotency_key": "ssh-" + stable[:48],
            "source_event_id": cursor if 0 < len(cursor) <= 200 else None,
            "time_quality": "unknown",
            "event_time": None,
            "source_payload": {
                "category": "authentication", "activity": "login", "outcome": outcome, "severity": severity,
                "summary": summary.format(user=user, ip=found["ip"], method=found.get("method") or "")[:512],
                "source_fields": fields,
            },
        }
        micros = str(entry.get("__REALTIME_TIMESTAMP") or "")
        if micros.isdigit():
            when = datetime.fromtimestamp(int(micros) / 1_000_000, tz=timezone.utc)
            body["event_time"] = when.isoformat(timespec="seconds").replace("+00:00", "Z")
            body["time_quality"] = "source"
        return body
    return None


def signing_message(path, timestamp, nonce, raw_body):
    digest = hashlib.sha256(raw_body).hexdigest()
    return "\n".join(("SENTINEL-EVENT-INGEST-V1", "POST", path, timestamp, nonce, digest)).encode("utf-8")


class Sender:
    def __init__(self, api, tenant, key_id, private_key_file, timeout=10, ca_file=None):
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        if not re.fullmatch(r"wlk_[0-9a-f]{32}", key_id):
            raise SystemExit("--key-id must look like wlk_ followed by 32 hex digits")
        if os.name != "nt":  # on Windows the installer restricts the key file with an ACL instead
            mode = os.stat(private_key_file).st_mode & 0o077
            if mode:
                raise SystemExit(f"{private_key_file} must not be readable by group/others (chmod 600)")
        if api.startswith("http://") and not re.match(r"http://(127\.0\.0\.1|localhost|\[::1\])(:|/|$)", api):
            raise SystemExit("--api over the network must use https://")
        self.context = ssl.create_default_context(cafile=ca_file) if ca_file else None
        with open(private_key_file, "rb") as fh:
            self.key = load_pem_private_key(fh.read(), password=None)
        self.path = f"/api/v1/tenants/{tenant}/events"
        self.url = api.rstrip("/") + self.path
        self.key_id, self.timeout = key_id, timeout

    def send(self, body, attempts=6):
        """Return ('accepted'|'duplicate'|'rejected', detail). Raises SystemExit on credential failure."""
        raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        delay = 1.0
        for attempt in range(1, attempts + 1):
            timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
            signature = self.key.sign(signing_message(self.path, timestamp, nonce, raw)).hex()
            request = urllib.request.Request(self.url, data=raw, method="POST", headers={
                "Content-Type": "application/json", "X-Sentinel-Key-Id": self.key_id,
                "X-Sentinel-Timestamp": timestamp, "X-Sentinel-Nonce": nonce, "X-Sentinel-Signature": signature})
            try:
                with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
                    result = json.loads(response.read() or b"{}")
                    return ("duplicate" if result.get("duplicate") else "accepted"), result.get("event_id", "")
            except urllib.error.HTTPError as error:
                detail = error.read()[:300].decode("utf-8", "replace")
                if error.code == 401:
                    raise SystemExit(f"Credentials rejected (401): {detail}. Check the key ID, key file and that the key is active.")
                if error.code in (408, 429, 503) or error.code >= 500:
                    detail = f"HTTP {error.code}"  # transient: retry with the same body and a fresh nonce/signature
                else:
                    return "rejected", f"HTTP {error.code}: {detail}"
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                detail = f"network: {error}"
            if attempt < attempts:
                time.sleep(delay)
                delay = min(delay * 2, 30)
        return "rejected", f"gave up after {attempts} attempts ({detail})"


def read_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh).get("cursor")
    except (FileNotFoundError, ValueError):
        return None


def write_state(path, cursor):
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"cursor": cursor}, fh)
    os.replace(tmp, path)


def journal_lines(cursor, since, follow):
    command = ["journalctl", "-o", "json", "--no-pager"]
    for identifier in IDENTIFIERS:
        command += ["-t", identifier]
    command += ["--after-cursor", cursor] if cursor else ["--since", since]
    if follow:
        command.append("--follow")
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    try:
        yield from process.stdout
    finally:
        process.terminate()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--private-key-file", required=True)
    parser.add_argument("--state-file", default=os.path.expanduser("~/.local/state/sentinel-ai/ssh-collector.json"))
    parser.add_argument("--since", default="-24h", help="journal start on first run (journalctl --since syntax; write negative values as --since=-24h)")
    parser.add_argument("--follow", action="store_true", help="keep running and send new events as they happen")
    parser.add_argument("--input-file", help="read journald JSON lines from a file instead of journalctl (testing)")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", args.tenant):
        raise SystemExit("invalid --tenant")

    sender = Sender(args.api, args.tenant, args.key_id, os.path.expanduser(args.private_key_file))
    cursor = None if args.input_file else read_state(args.state_file)
    source = open(args.input_file, encoding="utf-8") if args.input_file else journal_lines(cursor, args.since, args.follow)
    counts = {"accepted": 0, "duplicate": 0, "rejected": 0, "skipped": 0}
    print(f"SSH collector started (tenant {args.tenant}, resume={'yes' if cursor else 'no'})", flush=True)
    try:
        for line in source:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            body = parse_journal_entry(entry)
            if body is None:
                counts["skipped"] += 1
            else:
                outcome, detail = sender.send(body)
                counts[outcome] += 1
                summary = body["source_payload"]["summary"]
                print(f"{outcome:9} {summary}" + (f"  [{detail}]" if outcome == "rejected" else ""), flush=True)
                if outcome == "rejected" and detail.startswith("gave up"):
                    raise SystemExit("API unavailable; stopping without advancing the cursor so nothing is lost.")
            if not args.input_file and entry.get("__CURSOR"):
                write_state(args.state_file, entry["__CURSOR"])
    except KeyboardInterrupt:
        pass
    finally:
        print("Totals: " + ", ".join(f"{name}={value}" for name, value in counts.items()), flush=True)


if __name__ == "__main__":
    main()
