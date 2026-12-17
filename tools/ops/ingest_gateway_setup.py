#!/usr/bin/env python3
"""Network ingestion entrance for collectors on other machines (H3.2), without root.

WHAT IT DOES
  1. TLS certificate for the listen IP, issued by the existing local CA (idp-tls/ca.key).
  2. A second, separate Caddy front door (user service sentinel-ingest) on <listen-ip>:<port> that
     - answers only the allowed collector IPs (everyone else: 403),
     - forwards only POST /api/v1/tenants/<tenant>/events (signed ingestion, body <= 1 MB) and
       GET /health/ready to the local API; everything else: 404 (no dashboard, no other API);
     - serves the Windows setup file (built here with the real address, CA certificate and
       collector code) at /setup/sentinel-windows-setup.ps1 to the allowed IPs.
  3. Prints the SHA-256 of the setup file and the exact Windows command (it checks that SHA-256).
The firewall rule is a separate ROOT step: sudo bash tools/ops/ingest_root_setup.sh <collector-ip> <port>.

  python3 tools/ops/ingest_gateway_setup.py --listen-ip 192.168.159.142 --allow 192.168.159.143 [--dry-run]
Undo: systemctl --user disable --now sentinel-ingest; rm ~/.config/systemd/user/sentinel-ingest.service
      ~/.config/sentinel-ai/ingest ~/.local/share/sentinel-ai/ingest-www -r
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CFG = Path.home() / ".config" / "sentinel-ai"
WWW = Path.home() / ".local" / "share" / "sentinel-ai" / "ingest-www"
UNITS = Path.home() / ".config" / "systemd" / "user"
EMBED = ("tools/collector/windows_collector.py", "tools/collector/ssh_collector.py",
         "tools/collector/make_collector_key.py", "tools/ops/windows/sysmon-config.xml")
TEMPLATE = REPO / "tools/ops/windows/sentinel-windows-setup.template.ps1"
TENANT_PATH = r"^/api/v1/tenants/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}/events$"
DRY = False


def say(message):
    print(message, flush=True)


def run(cmd, **kw):
    if DRY:
        say("would run: " + " ".join(str(c) for c in cmd))
        return None
    return subprocess.run(cmd, check=True, **kw)


def host_addresses():
    if shutil.which("ip"):
        out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, check=False).stdout
        return {line.split()[3].split("/")[0] for line in out.splitlines() if len(line.split()) > 3}
    out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=False).stdout
    return set(out.split())


def certificate(ca_pem: Path, ca_key: Path, ip: str, out: Path):
    cert, key = out / "server.pem", out / "server.key"
    if cert.exists() and key.exists():
        same_ip = f"IP Address:{ip}" in subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"],
                                                       capture_output=True, text=True, check=False).stdout
        fresh = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-checkend", str(30 * 86400)],
                               capture_output=True, check=False).returncode == 0
        if same_ip and fresh:
            say(f"PASS: TLS certificate for {ip} exists and is valid for 30+ days: reused")
            return cert, key
    if not ca_key.exists():
        sys.exit(f"FAIL: local CA key {ca_key} not found (created by tools/ops/keycloak_setup.py)")
    if DRY:
        say(f"would issue a TLS certificate for IP {ip} from {ca_pem.name}")
        return cert, key
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    with tempfile.TemporaryDirectory() as tmp:
        csr, ext = Path(tmp) / "c.csr", Path(tmp) / "c.ext"
        ext.write_text(f"subjectAltName=IP:{ip}\nextendedKeyUsage=serverAuth\n"
                       "keyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=critical,CA:FALSE\n")
        quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        run(["openssl", "req", "-newkey", "rsa:3072", "-nodes", "-subj", "/CN=sentinel-ingest",
             "-keyout", str(key), "-out", str(csr)], **quiet)
        run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
             "-CAcreateserial", "-days", "397", "-sha256", "-extfile", str(ext), "-out", str(cert)], **quiet)
    os.chmod(key, 0o600)
    say(f"PASS: issued a TLS certificate for IP {ip} (397 days)")
    return cert, key


def caddyfile(ip, port, allow, cert, key, api, www):
    allowed = " ".join(allow)
    return f"""{{
	admin off
	auto_https off
	persist_config off
}}

https://{ip}:{port} {{
	bind {ip}
	tls {cert} {key}
	header -Server
	header X-Content-Type-Options nosniff
	@outsider not remote_ip {allowed}
	handle @outsider {{
		respond 403
	}}
	@ingest {{
		method POST
		path_regexp {TENANT_PATH}
	}}
	handle @ingest {{
		request_body {{
			max_size 1MB
		}}
		reverse_proxy {api}
	}}
	@health {{
		method GET
		path /health/ready
	}}
	handle @health {{
		reverse_proxy {api}
	}}
	@setup {{
		method GET
		path /setup/sentinel-windows-setup.ps1
	}}
	handle @setup {{
		root * {www}
		uri strip_prefix /setup
		file_server
	}}
	handle {{
		respond 404
	}}
}}
"""


def windows_setup(api_url, ca_pem: Path):
    entries = []
    from urllib.parse import urlsplit
    target = urlsplit(api_url)
    for relative in EMBED:
        data = (REPO / relative).read_bytes()
        if relative.endswith("sysmon-config.xml"):
            data = (data.replace(b"__SENTINEL_INGEST_IP__", target.hostname.encode())
                    .replace(b"__SENTINEL_INGEST_PORT__", str(target.port or 443).encode()))
        entries.append(f'"{Path(relative).name}" = "{base64.b64encode(data).decode()}"')
    entries.append(f'"sentinel-ca.pem" = "{base64.b64encode(ca_pem.read_bytes()).decode()}"')
    text = TEMPLATE.read_text(encoding="utf-8")
    if "__SENTINEL_API__" not in text or "__SENTINEL_FILES__" not in text:
        sys.exit("FAIL: setup template is missing its markers")
    text = text.replace("__SENTINEL_API__", api_url).replace("__SENTINEL_FILES__", "\n".join(entries))
    # Windows PowerShell 5.1 reads BOM-less files as the ANSI code page: write a UTF-8 BOM and CRLF.
    return ("﻿" + text.replace("\r\n", "\n").replace("\n", "\r\n")).encode("utf-8")


def main(argv=None):
    global DRY
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--listen-ip", required=True)
    p.add_argument("--allow", action="append", required=True, help="collector IP allowed to connect (repeatable)")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--api", default="http://127.0.0.1:8000")
    p.add_argument("--ca", default=str(CFG / "idp-tls" / "ca.pem"))
    p.add_argument("--ca-key", default=str(CFG / "idp-tls" / "ca.key"))
    p.add_argument("--caddy", default=str(Path.home() / ".local" / "bin" / "caddy"))
    p.add_argument("--no-systemd", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    DRY = args.dry_run

    try:
        listen = ipaddress.ip_address(args.listen_ip)
        allow = [ipaddress.ip_address(a) for a in args.allow]
    except ValueError as exc:
        sys.exit(f"FAIL: {exc}")
    if listen.is_loopback or listen.is_unspecified or not listen.is_private:
        sys.exit("FAIL: --listen-ip must be this machine's private LAN address (not 0.0.0.0, loopback or public)")
    if any(a.is_unspecified or a.is_loopback or not a.is_private or a.version != listen.version for a in allow):
        sys.exit("FAIL: --allow must be private collector addresses of the same IP version")
    if not 1024 < args.port < 65536:
        sys.exit("FAIL: --port must be 1025-65535 (no root needed)")
    if not DRY and str(listen) not in host_addresses():
        sys.exit(f"FAIL: {listen} is not an address of this machine")
    if not args.api.startswith(("http://127.0.0.1:", "http://localhost:")):
        sys.exit("FAIL: --api must be the local API")
    for name in (args.caddy, args.ca):
        if not Path(name).exists():
            sys.exit(f"FAIL: {name} not found (run tools/ops/sso_setup.py first)")

    ip = str(listen)
    api_url = f"https://{ip}:{args.port}"
    cfg = CFG / "ingest"
    say("== 1. TLS certificate")
    cert, key = certificate(Path(args.ca), Path(args.ca_key), ip, cfg / "tls")

    say("== 2. Windows setup file")
    data = windows_setup(api_url, Path(args.ca))
    digest = hashlib.sha256(data).hexdigest().upper()
    if not DRY:
        WWW.mkdir(parents=True, exist_ok=True)
        (WWW / "sentinel-windows-setup.ps1").write_bytes(data)
    say(f"PASS: setup file built ({len(data)} bytes, SHA-256 {digest})")

    say("== 3. Caddy front door")
    content = caddyfile(ip, args.port, [str(a) for a in allow], cert, key, args.api, WWW)
    conf = cfg / "Caddyfile"
    if DRY:
        say("would write " + str(conf) + ":\n" + "\n".join("    | " + line for line in content.splitlines()))
    else:
        cfg.mkdir(parents=True, exist_ok=True)
        conf.write_text(content)
        check = subprocess.run([args.caddy, "validate", "--config", str(conf), "--adapter", "caddyfile"],
                               capture_output=True, text=True, check=False)
        if check.returncode:
            sys.exit("FAIL: Caddyfile invalid: " + check.stderr.strip()[-400:])
        say(f"PASS: {conf} valid")

    say("== 4. service")
    if args.no_systemd or DRY:
        say("skipped" + (" (dry run)" if DRY else " (--no-systemd)"))
    else:
        UNITS.mkdir(parents=True, exist_ok=True)
        (UNITS / "sentinel-ingest.service").write_text(f"""[Unit]
Description=SENTINEL AI collector ingestion entrance (TLS, allow-listed IPs, signed events only)
Wants=sentinel-ai.service
After=sentinel-ai.service network-online.target
[Service]
ExecStart={args.caddy} run --config {conf} --adapter caddyfile
Restart=always
RestartSec=5
[Install]
WantedBy=default.target
""")
        run(["systemctl", "--user", "daemon-reload"])
        run(["systemctl", "--user", "enable", "--now", "sentinel-ingest.service"])
        run(["systemctl", "--user", "restart", "sentinel-ingest.service"])
        say("PASS: sentinel-ingest service enabled")

    say("\nWINDOWS COMMAND (administrator PowerShell):")
    say(windows_command(api_url, digest))
    if DRY:
        say("\nDRY RUN complete. Nothing was changed.")


def windows_command(api_url, digest):
    # The certificate is not trusted on Windows yet; the SHA-256 check makes the download safe anyway.
    # curl.exe (built into Windows 10 1803+) is used because PowerShell 5.1's "accept any certificate"
    # callback fails inside .NET ("unexpected error occurred on a send"), and curl names TLS errors.
    return ("$f=\"$env:TEMP\\sentinel-windows-setup.ps1\"; Remove-Item $f -ErrorAction SilentlyContinue; "
            f"curl.exe -sSk --fail --max-time 60 -o $f {api_url}/setup/sentinel-windows-setup.ps1; "
            "if (-not (Test-Path $f)) { Write-Host 'FAIL: download failed (see the curl message above)' -ForegroundColor Red } "
            f"elseif ((Get-FileHash $f -Algorithm SHA256).Hash -ne '{digest}') "
            "{ Write-Host 'FAIL: setup file fingerprint does not match - not running it' -ForegroundColor Red } "
            "else { Write-Host 'PASS: setup file fingerprint matches' -ForegroundColor Green; "
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f }")

if __name__ == "__main__":
    main()
