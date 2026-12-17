#!/usr/bin/env python3
"""Browser sign-in (SSO) for the dashboard at https://sentinel.test (security gate G2.1).

WHAT (as your normal user; idempotent; --dry-run changes nothing):
  1. Keycloak client `sentinel-web`: confidential, authorization code + PKCE (S256) only,
     exact redirect URI, access-token audience `sentinel-api`; secret -> private file.
  2. Random session-signing key (private file).
  3. TLS certificate for sentinel.test issued by the existing local CA (idp-tls/ca.key).
  4. API settings (bff.env) + a systemd drop-in so sentinel-ai.service loads them.
  5. Production build of the dashboard (frontend/dist).
  6. Caddy (official release, SHA-512 verified) serving the dashboard over HTTPS on
     127.0.0.1:18444 and forwarding /api and /health to the API on 127.0.0.1:8000.
  7. User service sentinel-web.service; restarts the API.
The one root step (port 443 on 127.0.0.2 + the hosts entry) is tools/ops/sso_root_setup.sh.
Prints no secrets.

  python3 tools/ops/sso_setup.py --dry-run
  python3 tools/ops/sso_setup.py
"""
from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools" / "ops"))
from keycloak_events_setup import Admin, read_admin_env

CFG = Path.home() / ".config" / "sentinel-ai"
RUNTIME = Path.home() / ".local" / "state" / "sentinel-ai" / "runtime"
UNITS = Path.home() / ".config" / "systemd" / "user"
CLIENT_ID = "sentinel-web"
CADDY_VERSION = "2.10.2"
CADDY_BASE = f"https://github.com/caddyserver/caddy/releases/download/v{CADDY_VERSION}"
CADDY_TAR = f"caddy_{CADDY_VERSION}_linux_amd64.tar.gz"
DRY = False


def say(message):
    print(message, flush=True)


def private_write(path: Path, text: str, mode=0o600):
    if DRY:
        say(f"would write {path} (mode {oct(mode)})")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.chmod(path, mode)


def run(cmd, **kw):
    if DRY:
        say("would run: " + " ".join(str(c) for c in cmd))
        return None
    return subprocess.run(cmd, check=True, **kw)


def keycloak_client(admin, origin):
    redirect = origin + "/api/v1/browser-auth/callback"
    wanted = {
        "clientId": CLIENT_ID, "name": "SENTINEL AI dashboard", "enabled": True, "protocol": "openid-connect",
        "publicClient": False, "standardFlowEnabled": True, "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
        "redirectUris": [redirect], "webOrigins": [origin], "rootUrl": origin, "baseUrl": "/",
        "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": origin + "/*"},
        "defaultClientScopes": ["basic", "roles", "profile", "email", "acr", "web-origins"],
        "protocolMappers": [{
            "name": "sentinel-api audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
            "consentRequired": False, "config": {"included.custom.audience": "sentinel-api",
                                                 "access.token.claim": "true", "id.token.claim": "false",
                                                 "introspection.token.claim": "true"}}],
    }
    found = admin.api("GET", f"/clients?clientId={CLIENT_ID}")
    if not found:
        if DRY:
            say(f"would create Keycloak client {CLIENT_ID} (code + PKCE S256, redirect {redirect})")
            return None
        admin.api("POST", "/clients", wanted)
        found = admin.api("GET", f"/clients?clientId={CLIENT_ID}")
        say(f"created Keycloak client {CLIENT_ID}")
    client = found[0]
    details = admin.api("GET", f"/clients/{client['id']}")
    drift = (details.get("redirectUris") != [redirect] or details.get("directAccessGrantsEnabled")
             or details.get("implicitFlowEnabled") or details.get("publicClient")
             or (details.get("attributes") or {}).get("pkce.code.challenge.method") != "S256")
    if drift:
        if not DRY:
            update = {**details, **{k: v for k, v in wanted.items() if k not in ("protocolMappers", "defaultClientScopes")}}
            update["attributes"] = {**(details.get("attributes") or {}), **wanted["attributes"]}
            admin.api("PUT", f"/clients/{client['id']}", update)
        say(("would correct" if DRY else "corrected") + f" {CLIENT_ID}: code + PKCE only, exact redirect URI")
    else:
        say(f"Keycloak client {CLIENT_ID} already correct: no change")
    mappers = admin.api("GET", f"/clients/{client['id']}/protocol-mappers/models") or []
    if not any(m.get("protocolMapper") == "oidc-audience-mapper" for m in mappers):
        if not DRY:
            admin.api("POST", f"/clients/{client['id']}/protocol-mappers/models", wanted["protocolMappers"][0])
        say(("would add" if DRY else "added") + " the sentinel-api audience to access tokens")
    if DRY:
        return None
    return admin.api("GET", f"/clients/{client['id']}/client-secret")["value"]


def web_certificate(ca_pem: Path, ca_key: Path, host: str, out: Path):
    cert, key = out / "server.pem", out / "server.key"
    if cert.exists() and key.exists():
        check = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-checkend", str(30 * 86400)],
                               capture_output=True, check=False)
        if check.returncode == 0:
            say(f"TLS certificate for {host} exists and is valid for 30+ days: reused")
            return cert, key
    if not ca_key.exists():
        sys.exit(f"FAILED: local CA key {ca_key} not found (created by tools/ops/keycloak_setup.py)")
    if DRY:
        say(f"would issue a TLS certificate for {host} from {ca_pem.name}")
        return cert, key
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    with tempfile.TemporaryDirectory() as tmp:
        csr, ext = Path(tmp) / "web.csr", Path(tmp) / "web.ext"
        ext.write_text(f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n"
                       "keyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=critical,CA:FALSE\n")
        quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        run(["openssl", "req", "-newkey", "rsa:3072", "-nodes", "-subj", f"/CN={host}",
             "-keyout", str(key), "-out", str(csr)], **quiet)
        run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
             "-CAcreateserial", "-days", "397", "-sha256", "-extfile", str(ext), "-out", str(cert)], **quiet)
    os.chmod(key, 0o600)
    say(f"issued a TLS certificate for {host} (397 days)")
    return cert, key


def install_caddy(target: Path):
    if target.exists():
        version = subprocess.run([str(target), "version"], capture_output=True, text=True, check=False).stdout
        if version.startswith(f"v{CADDY_VERSION}"):
            say(f"Caddy v{CADDY_VERSION} already installed")
            return
    if DRY:
        say(f"would download Caddy v{CADDY_VERSION} from GitHub and verify its SHA-512 checksum")
        return
    with tempfile.TemporaryDirectory() as tmp:
        tar, sums = Path(tmp) / CADDY_TAR, Path(tmp) / "sums.txt"
        for url, dest in ((f"{CADDY_BASE}/{CADDY_TAR}", tar),
                          (f"{CADDY_BASE}/caddy_{CADDY_VERSION}_checksums.txt", sums)):
            with urllib.request.urlopen(url, timeout=120) as response, open(dest, "wb") as fh:
                shutil.copyfileobj(response, fh)
        expected = next((line.split()[0] for line in sums.read_text().splitlines()
                         if line.endswith(" " + CADDY_TAR)), None)
        actual = hashlib.sha512(tar.read_bytes()).hexdigest()
        if not expected or expected != actual:
            sys.exit("FAILED: Caddy download does not match the official checksum; nothing installed")
        with tarfile.open(tar) as archive:
            member = archive.getmember("caddy")
            archive.extract(member, tmp, filter="data")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(Path(tmp) / "caddy", target)
        os.chmod(target, 0o755)
    say(f"installed Caddy v{CADDY_VERSION} (checksum verified) at {target}")


def caddyfile(cert, key, dist, port, api):
    # Static dashboard: strict CSP (own origin only); API responses keep their own headers.
    csp = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
           "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
           "object-src 'none'")
    return f"""{{
	admin off
	auto_https off
	persist_config off
}}

https://:{port} {{
	bind 127.0.0.1
	tls {cert} {key}
	encode gzip
	header Strict-Transport-Security "max-age=31536000"
	header -Server
	handle /api/* {{
		reverse_proxy {api}
	}}
	handle /health/* {{
		reverse_proxy {api}
	}}
	handle {{
		header Content-Security-Policy "{csp}"
		header X-Content-Type-Options nosniff
		header X-Frame-Options DENY
		header Referrer-Policy no-referrer
		header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()"
		root * {dist}
		try_files {{path}} /index.html
		file_server
	}}
}}
"""


def main(argv=None):
    global DRY
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--keycloak", default="https://sentinel-idp.test")
    p.add_argument("--realm", default="sentinel-dev")
    p.add_argument("--ca", default=str(CFG / "idp-tls" / "ca.pem"))
    p.add_argument("--ca-key", default=str(CFG / "idp-tls" / "ca.key"))
    p.add_argument("--admin-env", default=str(CFG / "keycloak-admin.env"))
    p.add_argument("--origin", default="https://sentinel.test")
    p.add_argument("--web-port", type=int, default=18444)
    p.add_argument("--api", default="127.0.0.1:8000")
    p.add_argument("--caddy", default=str(Path.home() / ".local" / "bin" / "caddy"))
    p.add_argument("--config-dir", default=str(CFG))
    p.add_argument("--runtime-dir", default=str(RUNTIME))
    p.add_argument("--no-systemd", action="store_true", help="skip unit files and restarts (rehearsal)")
    p.add_argument("--skip-build", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    DRY = args.dry_run
    cfg, runtime = Path(args.config_dir), Path(args.runtime_dir)
    host = args.origin.removeprefix("https://")

    say("== 1. Keycloak client for the dashboard")
    username, password = read_admin_env(Path(args.admin_env))
    secret = keycloak_client(Admin(args.keycloak, args.realm, args.ca, username, password), args.origin)
    if secret:
        private_write(cfg / "bff-client.secret", secret + "\n")
        say("wrote the client secret (mode 600)")

    say("== 2. Session signing key")
    key_file = cfg / "bff-session.key"
    if key_file.exists():
        say("session key exists: reused")
    else:
        private_write(key_file, secrets.token_urlsafe(48) + "\n")

    say(f"== 3. TLS certificate for {host}")
    cert, key = web_certificate(Path(args.ca), Path(args.ca_key), host, cfg / "web-tls")

    say("== 4. API settings for browser sign-in")
    private_write(runtime / "bff.env", "\n".join([
        "SENTINEL_BFF_ENABLED=1",
        f"SENTINEL_BFF_ISSUER={args.keycloak}/realms/{args.realm}",
        f"SENTINEL_BFF_CLIENT_ID={CLIENT_ID}",
        f"SENTINEL_BFF_PUBLIC_ORIGIN={args.origin}",
        f"SENTINEL_BFF_CLIENT_SECRET_FILE={cfg / 'bff-client.secret'}",
        f"SENTINEL_BFF_SESSION_KEY_FILE={key_file}",
    ]) + "\n")

    say("== 5. Dashboard production build")
    dist = REPO / "frontend" / "dist"
    if args.skip_build:
        say("skipped (--skip-build)")
    else:
        run(["npm", "run", "build"], cwd=REPO / "frontend", stdout=subprocess.DEVNULL)
        if not DRY:
            say(f"built {dist}")

    say("== 6. HTTPS front door (Caddy)")
    install_caddy(Path(args.caddy))
    private_write(cfg / "web" / "Caddyfile", caddyfile(cert, key, dist, args.web_port, args.api), 0o644)
    if not DRY and Path(args.caddy).exists():
        check = subprocess.run([args.caddy, "validate", "--config", str(cfg / "web" / "Caddyfile"),
                                "--adapter", "caddyfile"], capture_output=True, text=True, check=False)
        if check.returncode:
            sys.exit("FAILED: Caddyfile invalid: " + check.stderr.strip()[-300:])
        say("Caddyfile valid")

    say("== 7. Services")
    if args.no_systemd:
        say("skipped (--no-systemd)")
    else:
        private_write(UNITS / "sentinel-web.service", f"""[Unit]
Description=SENTINEL AI dashboard HTTPS front door (Caddy)
Wants=sentinel-ai.service
After=sentinel-ai.service
[Service]
ExecStart={args.caddy} run --config {cfg / 'web' / 'Caddyfile'} --adapter caddyfile
Restart=always
RestartSec=5
[Install]
WantedBy=default.target
""", 0o644)
        private_write(UNITS / "sentinel-ai.service.d" / "20-browser-sign-in.conf",
                      f"[Service]\nEnvironmentFile={runtime / 'bff.env'}\n", 0o644)
        run(["systemctl", "--user", "daemon-reload"])
        run(["systemctl", "--user", "enable", "--now", "sentinel-web.service"])
        run(["systemctl", "--user", "restart", "sentinel-ai.service", "sentinel-web.service"])
    say("\nDRY RUN complete. Nothing was changed." if DRY else
        "\nDONE. Next (root, once): sudo bash tools/ops/sso_root_setup.sh")


if __name__ == "__main__":
    main()
