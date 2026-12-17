#!/usr/bin/env python3
"""Get a real, short-lived SENTINEL AI access token from the local Keycloak.

WHAT: asks your Keycloak username/password (password is not echoed), requests a token from realm
      sentinel-dev (client sentinel-cli) over verified HTTPS, and prints the access token so you can
      paste it into the dashboard sign-in ("Access token"). With --whoami it prints only your user
      ID (subject) and expiry instead, which operators need to link your identity.
WHY:  real identity-provider sign-in before the full browser login (BFF) is enabled.
SAFETY: the token expires (about 15 minutes) and is printed only to your terminal. Do not paste it
        into chats, tickets or files.

Usage:  backend/.venv/bin/python tools/sentinel_token.py --username analyst1 [--whoami]
"""
import argparse
import base64
import getpass
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ISSUER = "https://sentinel-idp.test/realms/sentinel-dev"
DEFAULT_CA = Path.home() / ".config" / "sentinel-ai" / "idp-tls" / "ca.pem"


def claims(token):
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--username", required=True)
    p.add_argument("--ca", default=str(DEFAULT_CA), help="CA certificate that signed sentinel-idp.test")
    p.add_argument("--whoami", action="store_true", help="print subject and expiry instead of the token")
    args = p.parse_args()
    password = getpass.getpass(f"Keycloak password for {args.username}: ")
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "sentinel-cli", "scope": "openid",
                                   "username": args.username, "password": password}).encode()
    password = None
    request = urllib.request.Request(ISSUER + "/protocol/openid-connect/token", data=body, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(request, timeout=15, context=ssl.create_default_context(cafile=args.ca)) as response:
            token = json.loads(response.read())["access_token"]
    except urllib.error.HTTPError as error:
        detail = json.loads(error.read() or b"{}").get("error_description", "")
        sys.exit(f"Sign-in refused ({error.code}): {detail or 'check username and password'}")
    except (urllib.error.URLError, OSError) as error:
        sys.exit(f"Keycloak unreachable at {ISSUER}: {error}")
    info = claims(token)
    if info.get("iss") != ISSUER or "sentinel-api" not in (info.get("aud") if isinstance(info.get("aud"), list) else [info.get("aud")]):
        sys.exit("Unexpected token (issuer or audience mismatch); not printed.")
    if args.whoami:
        print(f"subject={info.get('sub')} username={info.get('preferred_username')} "
              f"expires_in={int(info.get('exp', 0) - time.time())}s")
    else:
        print(token)


if __name__ == "__main__":
    main()
