#!/usr/bin/env python3
"""Keycloak collector: send identity events (sign-ins, credential and role changes) to SENTINEL AI.

Reads the realm's user events and admin events through the Keycloak admin API with the
read-only client `sentinel-events-reader` (role view-events only, see
tools/ops/keycloak_events_setup.py), normalizes them and sends each one through signed
ingestion (same signing and retry rules as the SSH collector). A cursor (event time + ids)
in a private state file prevents duplicates and gaps; the API also de-duplicates by event id.

  python3 tools/collector/keycloak_collector.py --tenant tenant_default \\
      --key-id wlk_... --private-key-file ~/.config/sentinel-ai/keycloak-collector.pem --follow

Testing without Keycloak: --input-file events.json (a JSON list of Keycloak user/admin events).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ssh_collector import Sender  # shared signing + retry logic

CFG = Path.home() / ".config" / "sentinel-ai"
READER = "sentinel-events-reader"
PAGE = 100
MAX_PAGES = 50
_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
# Roles whose grant is a privilege escalation (realm-management roles and anything "admin").
PRIVILEGED = {"realm-admin", "manage-realm", "manage-users", "manage-clients", "manage-events",
              "manage-authorization", "manage-identity-providers", "impersonation", "create-client"}

LOGIN_SUCCESS = {"LOGIN", "CLIENT_LOGIN", "CODE_TO_TOKEN"}
LOGIN_FAILURE = {"LOGIN_ERROR", "CLIENT_LOGIN_ERROR", "CODE_TO_TOKEN_ERROR", "REFRESH_TOKEN_ERROR"}
CREDENTIAL = {  # type -> (activity, outcome, severity)
    "UPDATE_PASSWORD": ("password_changed", "success", "low"),
    "UPDATE_PASSWORD_ERROR": ("password_changed", "failure", "low"),
    "RESET_PASSWORD": ("password_reset", "success", "low"),
    "RESET_PASSWORD_ERROR": ("password_reset", "failure", "low"),
    "UPDATE_CREDENTIAL": ("credential_changed", "success", "low"),
    "UPDATE_TOTP": ("mfa_changed", "success", "low"),
    "REMOVE_TOTP": ("mfa_removed", "success", "medium"),
    "REMOVE_CREDENTIAL": ("credential_removed", "success", "medium"),
}


def _text(value, limit=128):
    return str(value)[:limit] if value not in (None, "") else None


def _when(ms):
    if not isinstance(ms, int) or ms <= 0:
        return None
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _body(event, kind, payload):
    event_id = str(event.get("id") or "")
    when = _when(event.get("time"))
    return {
        "schema_version": "1.0.0",
        "idempotency_key": f"keycloak-{kind}-{event_id}",
        "source_event_id": event_id,
        "event_time": when,
        "time_quality": "source" if when else "unknown",
        "source_payload": payload,
    }


def map_user_event(event, realm):
    """Normalized submission for a Keycloak user event, or None when it is not relevant."""
    kind, client = event.get("type"), event.get("clientId")
    if not _ID.fullmatch(str(event.get("id") or "")) or client == READER:
        return None  # malformed, or the collector's own sign-in (would be noise every poll)
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    user = _text(details.get("username")) or _text(event.get("userId")) or "(unknown)"
    fields = {"user.name": user, "idp.provider": "keycloak", "idp.realm": realm, "idp.event_type": kind}
    for key, value in (("user.id", event.get("userId")), ("source.ip", event.get("ipAddress")),
                       ("idp.client", client), ("idp.error", event.get("error")),
                       ("idp.grant_type", details.get("grant_type"))):
        if _text(value):
            fields[key] = _text(value)
    if kind in LOGIN_SUCCESS or kind in LOGIN_FAILURE:
        failed = kind in LOGIN_FAILURE
        reason = f" ({fields.get('idp.error')})" if failed and fields.get("idp.error") else ""
        payload = {"category": "authentication", "activity": "login",
                   "outcome": "failure" if failed else "success", "severity": "low" if failed else "info",
                   "summary": f"Keycloak sign-in {'failed' if failed else 'succeeded'} for {user} "
                              f"from {fields.get('source.ip', 'unknown')}{reason}"}
    elif kind == "LOGOUT":
        payload = {"category": "authentication", "activity": "logout", "outcome": "success",
                   "severity": "info", "summary": f"Keycloak sign-out for {user}"}
    elif kind in CREDENTIAL:
        activity, outcome, severity = CREDENTIAL[kind]
        payload = {"category": "iam", "activity": activity, "outcome": outcome, "severity": severity,
                   "summary": f"Keycloak {activity.replace('_', ' ')} for {user}"
                              + (" (failed)" if outcome == "failure" else "")}
    else:
        return None
    payload["summary"] = payload["summary"][:512]
    payload["source_fields"] = fields
    return _body(event, "user", payload)


def _roles(representation):
    try:
        data = json.loads(representation) if isinstance(representation, str) else representation
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return [str(role.get("name"))[:64] for role in data or [] if isinstance(role, dict) and role.get("name")]


def map_admin_event(event, realm):
    """Normalized submission for a Keycloak admin event (role grants, user changes), or None."""
    if not _ID.fullmatch(str(event.get("id") or "")):
        return None
    resource, operation = event.get("resourceType"), event.get("operationType")
    path = str(event.get("resourcePath") or "")
    auth = event.get("authDetails") if isinstance(event.get("authDetails"), dict) else {}
    target = re.match(r"^users/([A-Za-z0-9-]{1,64})", path)
    fields = {"idp.provider": "keycloak", "idp.realm": realm, "iam.resource_type": str(resource)[:64],
              "iam.operation": str(operation)[:32]}
    for key, value in (("iam.actor_user_id", auth.get("userId")), ("source.ip", auth.get("ipAddress")),
                       ("iam.target_user_id", target.group(1) if target else None)):
        if _text(value):
            fields[key] = _text(value)
    if resource in ("REALM_ROLE_MAPPING", "CLIENT_ROLE_MAPPING") and operation in ("CREATE", "DELETE"):
        roles = _roles(event.get("representation"))
        privileged = any(role in PRIVILEGED or "admin" in role.lower() for role in roles)
        granted = operation == "CREATE"
        activity = ("privileged_role_granted" if privileged else "role_granted") if granted else "role_revoked"
        fields["iam.roles"] = ",".join(roles)[:256] or "(unknown)"
        fields["iam.privileged"] = privileged
        payload = {"category": "iam", "activity": activity, "outcome": "success",
                   "severity": "medium" if granted and privileged else "low",  # the specific rule raises "high"
                   "summary": f"Keycloak role{'s' if len(roles) != 1 else ''} {fields['iam.roles']} "
                              f"{'granted to' if granted else 'removed from'} user "
                              f"{fields.get('iam.target_user_id', 'unknown')}"}
    elif resource == "USER" and operation in ("CREATE", "DELETE") and target:
        payload = {"category": "iam", "activity": "user_created" if operation == "CREATE" else "user_deleted",
                   "outcome": "success", "severity": "low",
                   "summary": f"Keycloak user {target.group(1)} {'created' if operation == 'CREATE' else 'deleted'}"}
    else:
        return None
    payload["summary"] = payload["summary"][:512]
    payload["source_fields"] = fields
    return _body(event, "admin", payload)


class Keycloak:
    def __init__(self, base, realm, ca, secret):
        self.base, self.realm, self.secret = base.rstrip("/"), realm, secret
        self.context = ssl.create_default_context(cafile=ca) if base.startswith("https://") else None
        self.token, self.expires = None, 0.0

    def _open(self, request):
        with urllib.request.urlopen(request, timeout=20, context=self.context) as response:
            return json.loads(response.read() or b"null")

    def _authorize(self):
        if self.token and time.monotonic() < self.expires - 30:
            return
        form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": READER,
                                       "client_secret": self.secret}).encode()
        data = self._open(urllib.request.Request(
            f"{self.base}/realms/{self.realm}/protocol/openid-connect/token", data=form, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"}))
        self.token, self.expires = data["access_token"], time.monotonic() + int(data.get("expires_in", 60))

    def events(self, kind, first):
        self._authorize()
        url = f"{self.base}/admin/realms/{self.realm}/{kind}?first={first}&max={PAGE}"
        return self._open(urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token}))


def new_events(fetch, cursor):
    """Events newer than cursor, oldest first. Keycloak returns newest first, so page until older."""
    since, seen = cursor.get("time", 0), set(cursor.get("ids", []))
    collected = []
    for page in range(MAX_PAGES):
        batch = fetch(page * PAGE) or []
        for event in batch:
            when = event.get("time") if isinstance(event.get("time"), int) else 0
            if when < since or (when == since and event.get("id") in seen):
                return list(reversed(collected))
            collected.append(event)
        if len(batch) < PAGE:
            break
    return list(reversed(collected))


def advance(cursor, events):
    if not events:
        return cursor
    last = max(event["time"] for event in events if isinstance(event.get("time"), int))
    ids = [event.get("id") for event in events if event.get("time") == last]
    if last == cursor.get("time"):
        ids = sorted(set(cursor.get("ids", [])) | set(ids))
    return {"time": last, "ids": ids[-200:]}


def read_cursors(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return {"events": data.get("events", {}), "admin-events": data.get("admin-events", {})}
    except (FileNotFoundError, ValueError):
        return {"events": {}, "admin-events": {}}


def write_cursors(path, cursors):
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cursors, fh)
    os.replace(tmp, path)


def read_secret(path):
    if os.stat(path).st_mode & 0o077:
        raise SystemExit(f"{path} must not be readable by group/others (chmod 600)")
    return Path(path).read_text().strip()


def send_all(sender, events, mapper, realm, counts):
    for event in events:
        body = mapper(event, realm)
        if body is None:
            counts["skipped"] += 1
            continue
        outcome, detail = sender.send(body)
        counts[outcome] += 1
        print(f"{outcome:9} {body['source_payload']['summary']}" + (f"  [{detail}]" if outcome == "rejected" else ""),
              flush=True)
        if outcome == "rejected" and detail.startswith("gave up"):
            raise SystemExit("API unavailable; stopping without advancing the cursor so nothing is lost.")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default="http://127.0.0.1:8000")
    p.add_argument("--tenant", required=True)
    p.add_argument("--key-id", required=True)
    p.add_argument("--private-key-file", required=True)
    p.add_argument("--keycloak", default="https://sentinel-idp.test")
    p.add_argument("--realm", default="sentinel-dev")
    p.add_argument("--ca", default=str(CFG / "idp-tls" / "ca.pem"))
    p.add_argument("--secret-file", default=str(CFG / "keycloak-events.secret"))
    p.add_argument("--state-file", default=os.path.expanduser("~/.local/state/sentinel-ai/keycloak-collector.json"))
    p.add_argument("--follow", action="store_true", help="keep polling every --interval seconds")
    p.add_argument("--interval", type=int, default=15)
    p.add_argument("--input-file", help="JSON list of Keycloak events instead of the admin API (testing)")
    args = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", args.tenant):
        raise SystemExit("invalid --tenant")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.realm):
        raise SystemExit("invalid --realm")
    sender = Sender(args.api, args.tenant, args.key_id, os.path.expanduser(args.private_key_file))
    counts = {"accepted": 0, "duplicate": 0, "rejected": 0, "skipped": 0}
    print(f"Keycloak collector started (tenant {args.tenant}, realm {args.realm})", flush=True)
    try:
        if args.input_file:
            events = json.loads(Path(args.input_file).read_text())
            for event in sorted(events, key=lambda e: e.get("time", 0)):
                mapper = map_admin_event if "operationType" in event else map_user_event
                send_all(sender, [event], mapper, args.realm, counts)
            return
        keycloak = Keycloak(args.keycloak, args.realm, args.ca, read_secret(os.path.expanduser(args.secret_file)))
        cursors = read_cursors(args.state_file)
        while True:
            try:
                for kind, mapper in (("events", map_user_event), ("admin-events", map_admin_event)):
                    batch = new_events(lambda first, kind=kind: keycloak.events(kind, first), cursors[kind])
                    send_all(sender, batch, mapper, args.realm, counts)
                    cursors[kind] = advance(cursors[kind], batch)
                    write_cursors(args.state_file, cursors)
            except (urllib.error.URLError, TimeoutError, ConnectionError, KeyError, ValueError) as error:
                print(f"Keycloak unavailable ({type(error).__name__}); retrying", flush=True)
            if not args.follow:
                break
            time.sleep(max(5, args.interval))
    except KeyboardInterrupt:
        pass
    finally:
        print("Totals: " + ", ".join(f"{name}={value}" for name, value in counts.items()), flush=True)


if __name__ == "__main__":
    main()
