#!/usr/bin/env python3
"""Turn on Keycloak event recording and create a read-only events client (W2.3).

WHAT: 1) realm `sentinel-dev`: record user events (logins, failures, credential changes; kept 7 days)
         and admin events with details (role grants, user changes),
      2) a confidential client `sentinel-events-reader` whose service account has ONLY the
         realm-management role `view-events`,
      3) its client secret written to ~/.config/sentinel-ai/keycloak-events.secret (mode 600).
WHY:  the Keycloak collector (tools/collector/keycloak_collector.py) reads these events.
SAFETY: idempotent (re-running changes nothing that is already right); --dry-run only reads.
        Uses the Keycloak admin login from ~/.config/sentinel-ai/keycloak-admin.env. Prints no secrets.

Usage (from ~/sentinel-ai):
  python3 tools/ops/keycloak_events_setup.py --dry-run
  python3 tools/ops/keycloak_events_setup.py
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CFG = Path.home() / ".config" / "sentinel-ai"
CLIENT_ID = "sentinel-events-reader"
EVENT_TYPES = [
    "LOGIN", "LOGIN_ERROR", "LOGOUT", "CODE_TO_TOKEN", "CODE_TO_TOKEN_ERROR",
    "CLIENT_LOGIN", "CLIENT_LOGIN_ERROR", "REFRESH_TOKEN_ERROR",
    "UPDATE_PASSWORD", "UPDATE_PASSWORD_ERROR", "UPDATE_CREDENTIAL", "REMOVE_CREDENTIAL",
    "UPDATE_TOTP", "REMOVE_TOTP", "RESET_PASSWORD", "RESET_PASSWORD_ERROR",
]
EXPIRATION_SECONDS = 7 * 24 * 3600


def say(message):
    print(message, flush=True)


class Admin:
    def __init__(self, base, realm, ca, username, password):
        self.base, self.realm = base.rstrip("/"), realm
        self.context = ssl.create_default_context(cafile=ca) if base.startswith("https://") else None
        token = self._request("POST", f"{self.base}/realms/master/protocol/openid-connect/token",
                              form={"grant_type": "password", "client_id": "admin-cli",
                                    "username": username, "password": password})
        self.token = token["access_token"]

    def _request(self, method, url, *, body=None, form=None, auth=True):
        headers = {"Accept": "application/json"}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if auth and hasattr(self, "token"):
            headers["Authorization"] = "Bearer " + self.token
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=20, context=self.context) as response:
                raw = response.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as error:
            detail = error.read()[:200].decode("utf-8", "replace")
            sys.exit(f"FAILED: {method} {url.split('?')[0]} -> HTTP {error.code} {detail}")
        except urllib.error.URLError as error:
            sys.exit(f"FAILED: cannot reach Keycloak at {self.base}: {error.reason}")

    def api(self, method, path, body=None):
        return self._request(method, f"{self.base}/admin/realms/{self.realm}{path}", body=body)


def read_admin_env(path):
    values = {}
    for line in path.read_text().splitlines():
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values["KC_BOOTSTRAP_ADMIN_USERNAME"], values["KC_BOOTSTRAP_ADMIN_PASSWORD"]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--base-url", default="https://sentinel-idp.test")
    p.add_argument("--realm", default="sentinel-dev")
    p.add_argument("--ca", default=str(CFG / "idp-tls" / "ca.pem"))
    p.add_argument("--admin-env", default=str(CFG / "keycloak-admin.env"))
    p.add_argument("--secret-file", default=str(CFG / "keycloak-events.secret"))
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)

    say("== 1. Admin login")
    username, password = read_admin_env(Path(args.admin_env))
    admin = Admin(args.base_url, args.realm, args.ca, username, password)
    say(f"logged in to {args.base_url} as the Keycloak admin")

    say("== 2. Event recording")
    config = admin.api("GET", "/events/config")
    wanted = {"eventsEnabled": True, "eventsExpiration": EXPIRATION_SECONDS,
              "enabledEventTypes": EVENT_TYPES, "adminEventsEnabled": True, "adminEventsDetailsEnabled": True}
    current = {key: config.get(key) for key in wanted}
    if current["enabledEventTypes"] is not None:
        current["enabledEventTypes"] = sorted(current["enabledEventTypes"])
    if current == {**wanted, "enabledEventTypes": sorted(EVENT_TYPES)}:
        say("already recording user and admin events: no change")
    elif args.dry_run:
        say("would enable user events (7 days) and admin events with details")
    else:
        admin.api("PUT", "/events/config", {**config, **wanted})
        say("enabled user events (7 days) and admin events with details")

    say(f"== 3. Read-only client {CLIENT_ID}")
    found = admin.api("GET", f"/clients?clientId={CLIENT_ID}")
    if not found:
        if args.dry_run:
            say("would create the client and grant only view-events")
            say("\nDRY RUN complete. Nothing was changed.")
            return
        admin.api("POST", "/clients", {
            "clientId": CLIENT_ID, "name": "SENTINEL AI events reader", "enabled": True,
            "publicClient": False, "serviceAccountsEnabled": True, "standardFlowEnabled": False,
            "implicitFlowEnabled": False, "directAccessGrantsEnabled": False, "protocol": "openid-connect",
            "fullScopeAllowed": False, "defaultClientScopes": ["basic", "roles", "kc-admin-api"], "optionalClientScopes": []})
        found = admin.api("GET", f"/clients?clientId={CLIENT_ID}")
        say("created the client")
    client = found[0]
    account = admin.api("GET", f"/clients/{client['id']}/service-account-user")
    management = admin.api("GET", "/clients?clientId=realm-management")[0]
    granted = admin.api("GET", f"/users/{account['id']}/role-mappings/clients/{management['id']}") or []
    if any(role["name"] == "view-events" for role in granted):
        say("service account already has view-events: no change")
    elif args.dry_run:
        say("would grant view-events to the service account")
    else:
        role = admin.api("GET", f"/clients/{management['id']}/roles/view-events")
        admin.api("POST", f"/users/{account['id']}/role-mappings/clients/{management['id']}", [role])
        say("granted view-events (and nothing else) to the service account")
    # Tokens may carry only view-events (no full scope). The admin API (Keycloak 26.8+) also
    # requires the `kc-admin-api` scope (admin API audience) and `basic` (the `sub` claim).
    details = admin.api("GET", f"/clients/{client['id']}")
    if details.get("fullScopeAllowed", True):
        if not args.dry_run:
            admin.api("PUT", f"/clients/{client['id']}", {**details, "fullScopeAllowed": False})
        say(("would turn" if args.dry_run else "turned") + " off full scope: tokens carry only mapped roles")
    mapped = admin.api("GET", f"/clients/{client['id']}/scope-mappings/clients/{management['id']}") or []
    if not any(role["name"] == "view-events" for role in mapped):
        if not args.dry_run:
            role = admin.api("GET", f"/clients/{management['id']}/roles/view-events")
            admin.api("POST", f"/clients/{client['id']}/scope-mappings/clients/{management['id']}", [role])
        say(("would map" if args.dry_run else "mapped") + " view-events into the client's token scope")
    scopes = {scope["name"] for scope in admin.api("GET", f"/clients/{client['id']}/default-client-scopes") or []}
    for name in ("basic", "roles", "kc-admin-api"):
        if name not in scopes:
            match = [scope for scope in admin.api("GET", "/client-scopes") if scope["name"] == name]
            if not match:
                sys.exit(f"FAILED: realm has no client scope named {name!r}")
            if not args.dry_run:
                admin.api("PUT", f"/clients/{client['id']}/default-client-scopes/{match[0]['id']}")
            say(("would add" if args.dry_run else "added") + f" the {name!r} client scope")
    extra = [role["name"] for role in granted if role["name"] != "view-events"]
    if extra:
        say(f"WARNING: the service account also has {extra}; remove them in the Keycloak admin console")

    say("== 4. Client secret (private file)")
    if args.dry_run:
        say(f"would write the secret to {args.secret_file} (mode 600)")
        say("\nDRY RUN complete. Nothing was changed.")
        return
    secret = admin.api("GET", f"/clients/{client['id']}/client-secret")["value"]
    path = Path(args.secret_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(secret + "\n")
    os.chmod(path, 0o600)
    say(f"wrote {path} (mode 600)")
    say("\nDONE. Next: register a collector key for keycloak and start the Keycloak collector.")


if __name__ == "__main__":
    main()
