#!/usr/bin/env python3
"""Create a script-managed local Keycloak for SENTINEL AI sign-in (M7b step C).

WHAT: 1) local CA + TLS certificate for sentinel-idp.test, 2) a new container `sentinel-keycloak`
      (same image, hostname and port 127.0.0.1:18443 as before, so the existing systemd socket on
      127.0.0.1:443 keeps forwarding to it) with a generated admin password and a persistent volume,
      3) realm `sentinel-dev` with a public client `sentinel-cli` (direct grant, access-token audience
      `sentinel-api`) and the users you name (you type their passwords; nothing is printed),
      4) points the API's local-IdP CA setting at the new CA, 5) a user unit so it starts at boot.
WHY:  the previous Keycloak container had no admin account, so it could not be configured.
SAFETY: --dry-run changes nothing. The old container is only STOPPED, never deleted. Secrets live in
        ~/.config/sentinel-ai (mode 600); the realm import file with passwords is deleted after import.

Usage (from ~/sentinel-ai):
  python3 tools/ops/keycloak_setup.py --dry-run --user admin1 --user analyst1
  python3 tools/ops/keycloak_setup.py --user admin1 --user analyst1
"""
import argparse
import getpass
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

IMAGE = "quay.io/keycloak/keycloak:26.8.2"
HOST = "sentinel-idp.test"
REALM = "sentinel-dev"
NAME = "sentinel-keycloak"
OLD = "sentinel-keycloak-https-dev"
CFG = Path.home() / ".config" / "sentinel-ai"
TLS = CFG / "idp-tls"
IDENTITY_ENV = Path.home() / ".local" / "state" / "sentinel-ai" / "runtime" / "identity-local.env"
DRY = False


def say(message):
    print(message, flush=True)


def run(cmd, *, check=True, capture=False, input_text=None):
    if DRY:
        say("DRY-RUN: " + " ".join(cmd))
        return ""
    proc = subprocess.run(cmd, capture_output=True, text=True, input=input_text)
    if check and proc.returncode != 0:
        sys.exit(f"FAILED: {' '.join(cmd[:3])}...: {(proc.stderr or proc.stdout).strip()[:400]}")
    return proc.stdout


def private_write(path, text, mode=0o600):
    if DRY:
        say(f"DRY-RUN: write {path} (mode {oct(mode)})")
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, mode)


def make_tls():
    say("== 1. TLS certificate for " + HOST)
    if (TLS / "server.pem").exists() and not DRY:
        say(f"exists: {TLS} (reused)")
        return
    if not DRY:
        TLS.mkdir(parents=True, exist_ok=True)
        os.chmod(TLS, 0o700)
    run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "825", "-subj", "/CN=SENTINEL AI local dev CA",
         "-keyout", str(TLS / "ca.key"), "-out", str(TLS / "ca.pem"),
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    run(["openssl", "req", "-newkey", "rsa:3072", "-nodes", "-subj", f"/CN={HOST}",
         "-keyout", str(TLS / "server.key"), "-out", str(TLS / "server.csr")])
    ext = TLS / "server.ext"
    private_write(ext, f"subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n", 0o644)
    run(["openssl", "x509", "-req", "-in", str(TLS / "server.csr"), "-CA", str(TLS / "ca.pem"), "-CAkey", str(TLS / "ca.key"),
         "-CAcreateserial", "-days", "397", "-sha256", "-extfile", str(ext), "-out", str(TLS / "server.pem")])
    if not DRY:
        for name in ("ca.key", "server.key"):
            os.chmod(TLS / name, 0o600)


def realm_document(users):
    return {
        "realm": REALM, "enabled": True, "sslRequired": "external", "accessTokenLifespan": 900,
        "bruteForceProtected": True, "registrationAllowed": False,
        "clients": [{
            "clientId": "sentinel-cli", "name": "SENTINEL AI sign-in", "enabled": True, "publicClient": True,
            "standardFlowEnabled": False, "directAccessGrantsEnabled": True, "implicitFlowEnabled": False,
            "serviceAccountsEnabled": False, "protocol": "openid-connect",
            "protocolMappers": [{"name": "sentinel-api audience", "protocol": "openid-connect",
                                 "protocolMapper": "oidc-audience-mapper", "consentRequired": False,
                                 "config": {"included.custom.audience": "sentinel-api", "access.token.claim": "true",
                                            "id.token.claim": "false", "introspection.token.claim": "true"}}],
        }],
        "users": [{"username": name, "enabled": True, "emailVerified": True, "email": f"{name}@sentinel.local",
                   "firstName": name, "lastName": "SENTINEL",
                   "credentials": [{"type": "password", "value": password, "temporary": False}]}
                  for name, password in users],
    }


def main():
    global DRY
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--user", action="append", required=True, help="Keycloak username to create (repeatable)")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()
    DRY = args.dry_run

    say("== Preflight")
    for tool in ("podman", "openssl", "curl"):
        if not shutil.which(tool):
            sys.exit(f"FAILED: {tool} not found")
    exists = subprocess.run(["podman", "container", "exists", NAME]).returncode == 0
    if exists:
        sys.exit(f"FAILED: container {NAME} already exists. Nothing changed. (Re-runs are not needed; to start over, ask first.)")
    if not IDENTITY_ENV.exists():
        sys.exit(f"FAILED: {IDENTITY_ENV} not found (expected from earlier identity setup)")
    for name in args.user:
        if not name.isascii() or not name.replace("-", "").replace("_", "").replace(".", "").isalnum():
            sys.exit(f"FAILED: invalid username {name!r}")
    users = []
    for name in args.user:
        if DRY:
            users.append((name, "dry-run"))
            continue
        first = getpass.getpass(f"Password for Keycloak user {name} (min 12 chars): ")
        if len(first) < 12 or first != getpass.getpass("Repeat: "):
            sys.exit("FAILED: password too short or not repeated exactly")
        users.append((name, first))

    make_tls()

    say("== 2. Admin credentials and realm import (private files)")
    if not DRY:
        CFG.mkdir(parents=True, exist_ok=True)
    private_write(CFG / "keycloak-admin.env",
                  f"KC_BOOTSTRAP_ADMIN_USERNAME=sentinel-admin\nKC_BOOTSTRAP_ADMIN_PASSWORD={secrets.token_urlsafe(24)}\n")
    import_dir = CFG / "keycloak-import"
    if not DRY:
        import_dir.mkdir(exist_ok=True)
        os.chmod(import_dir, 0o700)
    private_write(import_dir / f"{REALM}.json", json.dumps(realm_document(users), indent=1))
    users = None

    say("== 3. Replace the running Keycloak (old container is stopped, not deleted)")
    run(["podman", "stop", "-t", "20", OLD], check=False)
    run(["systemctl", "--user", "disable", "--now", f"container-{OLD}.service"], check=False)
    run(["podman", "run", "-d", "--name", NAME, "--userns", "keep-id:uid=1000,gid=0",
         "-p", "127.0.0.1:18443:8443", "--env-file", str(CFG / "keycloak-admin.env"),
         "-v", "sentinel-keycloak-data:/opt/keycloak/data",
         "-v", f"{import_dir}:/opt/keycloak/data/import:ro",
         "-v", f"{TLS}:/tls:ro", IMAGE,
         "start-dev", "--import-realm", f"--hostname=https://{HOST}", "--hostname-strict=true",
         "--http-enabled=false", "--https-certificate-file=/tls/server.pem",
         "--https-certificate-key-file=/tls/server.key"])

    say("== 4. Wait for the realm over https://" + HOST + " (port 443 forwards to 18443)")
    url = f"https://{HOST}/realms/{REALM}/.well-known/openid-configuration"
    ok = DRY
    for _ in range(60):
        if DRY:
            break
        result = subprocess.run(["curl", "-s", "--cacert", str(TLS / "ca.pem"), url], capture_output=True, text=True)
        if f'"issuer":"https://{HOST}/realms/{REALM}"' in result.stdout:
            ok = True
            break
        time.sleep(3)
    if not ok:
        sys.exit("FAILED: Keycloak realm not reachable; check: podman logs --tail 40 " + NAME)
    say("realm reachable with the new CA")
    if not DRY:
        (import_dir / f"{REALM}.json").unlink()  # contains passwords; realm is now stored in the volume
        say("deleted the realm import file (passwords are no longer on disk in clear text)")

    say("== 5. Point the API at the new CA, autostart, restart")
    if not DRY:
        backup = IDENTITY_ENV.with_name(IDENTITY_ENV.name + ".bak-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
        shutil.copy2(IDENTITY_ENV, backup)
        os.chmod(backup, 0o600)
        lines = [line for line in IDENTITY_ENV.read_text().splitlines() if not line.startswith("SENTINEL_LOCAL_IDP_TLS_CA=")]
        lines.append(f"SENTINEL_LOCAL_IDP_TLS_CA={TLS / 'ca.pem'}")
        private_write(IDENTITY_ENV, "\n".join(lines) + "\n")
        say(f"updated {IDENTITY_ENV.name} (backup: {backup.name})")
        unit = Path.home() / ".config/systemd/user" / f"container-{NAME}.service"
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(f"[Unit]\nDescription=SENTINEL AI Keycloak\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                        f"ExecStart=/usr/bin/env podman start {NAME}\nExecStop=/usr/bin/env podman stop -t 30 {NAME}\n"
                        f"TimeoutStartSec=180\n[Install]\nWantedBy=default.target\n")
    run(["systemctl", "--user", "daemon-reload"])
    run(["systemctl", "--user", "enable", f"container-{NAME}.service"])
    run(["systemctl", "--user", "restart", "sentinel-ai"])
    say("\nDRY RUN complete. Nothing was changed." if DRY else "\nDONE. Next: register the provider and link users (see the report).")


if __name__ == "__main__":
    main()
