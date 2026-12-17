#!/usr/bin/env python3
"""Rotate the SENTINEL AI tenant-context signing key safely.

WHAT:  Generates a new key + key_id, activates it in PostgreSQL, writes it to
       .env, restarts the service, proves the database accepts the new key,
       then revokes every other key and proves the old ones are rejected.
WHY:   Signing keys that were exposed must stop working; doing this by hand
       has repeatedly leaked key values into output and reports.
SAFETY: Never prints, logs or passes a key value on a command line. Key
       material goes to PostgreSQL only over stdin, and to .env only (mode 600).
       Any 64-hex string in captured output is masked before printing.

Usage (from the repo root, on the VM):
  python3 tools/rotate_tenant_context_key.py --dry-run   # read-only checks
  python3 tools/rotate_tenant_context_key.py             # perform rotation
"""
import argparse
import datetime
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.request

KEY_ID_VAR = "SENTINEL_TENANT_CONTEXT_KEY_ID"
SECRET_VAR = "SENTINEL_TENANT_CONTEXT_SECRET_HEX"
HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def mask(text):
    return HEX64.sub("<hidden>", text or "")


def say(msg):
    print(mask(msg), flush=True)


def fail(msg):
    say(f"FAILED: {msg}")
    sys.exit(1)


def psql(args, sql):
    """Run SQL via stdin inside the container. Returns (ok, stdout, stderr)."""
    cmd = ["podman", "exec", "-i", args.container, "psql", "-X", "-q", "-At",
           "-U", args.db_user, "-d", args.db_name]
    proc = subprocess.run(cmd, input=sql, capture_output=True, text=True)
    return proc.returncode == 0, proc.stdout, proc.stderr


def read_env(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()


def env_value(lines, name):
    for line in lines:
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


def write_env(path, lines, updates):
    seen = set()
    out = []
    for line in lines:
        name = line.split("=", 1)[0] if "=" in line else None
        if name in updates:
            out.append(f"{name}={updates[name]}")
            seen.add(name)
        else:
            out.append(line)
    for name, value in updates.items():
        if name not in seen:
            out.append(f"{name}={value}")
    tmp = path + ".rotate-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def service_prop(args, prop):
    proc = subprocess.run(["systemctl", "--user", "show", args.service, "-p", prop, "--value"],
                          capture_output=True, text=True)
    return proc.stdout.strip()


def running_key_id(args):
    pid = service_prop(args, "MainPID")
    if not pid or pid == "0":
        return None
    try:
        with open(f"/proc/{pid}/environ", "rb") as fh:
            for item in fh.read().split(b"\0"):
                if item.startswith(KEY_ID_VAR.encode() + b"="):
                    return item.split(b"=", 1)[1].decode()
    except OSError:
        return None
    return None


def db_check(args, key_id, secret_hex):
    """Call sentinel_set_tenant_context in a rolled-back transaction.

    Returns 'accepted' if key + signature passed (the fake principal is then
    refused as 'unauthorized tenant context'), 'rejected-key' if the key is
    inactive/unknown, or the masked error text otherwise.
    """
    principal, tenant = "rotation-check-principal", "rotation-check-tenant"
    expires = int(time.time()) + 120
    nonce = secrets.token_hex(16)
    if secret_hex:
        payload = "\n".join(("SENTINEL-TENANT-ASSERTION-V1", principal, tenant, str(expires), nonce))
        sig = hmac.new(bytes.fromhex(secret_hex), payload.encode(), hashlib.sha256).hexdigest()
    else:
        sig = secrets.token_hex(32)
    sql = ("BEGIN;\n"
           f"SELECT sentinel_set_tenant_context('{principal}','{tenant}',{expires},"
           f"'{nonce}','{sig}','{key_id}');\n"
           "ROLLBACK;\n")
    _, out, err = psql(args, sql)
    text = out + err
    if "unauthorized tenant context" in text:
        return "accepted"
    if "invalid tenant context key" in text:
        return "rejected-key"
    return "unexpected: " + mask(text.strip())[:300]


def health(args):
    url = f"http://127.0.0.1:{args.port}/health/ready"
    for _ in range(20):
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(1.5)
    return False


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--env-file", default=os.path.expanduser("~/sentinel-ai/.env"))
    p.add_argument("--container", default="sentinel-batch9-postgres")
    p.add_argument("--db-user", default="sentinel_dev")
    p.add_argument("--db-name", default="sentinel_dev")
    p.add_argument("--service", default="sentinel-ai")
    p.add_argument("--port", default="8000")
    p.add_argument("--dry-run", action="store_true", help="read-only checks, change nothing")
    args = p.parse_args()
    env_path = os.path.abspath(args.env_file)

    say("== 1. Preflight (read-only)")
    if not os.path.isfile(env_path):
        fail(f".env not found at {env_path}")
    lines = read_env(env_path)
    say(f".env: {env_path} (mode {oct(os.stat(env_path).st_mode & 0o777)})")
    say(f".env {KEY_ID_VAR}: {env_value(lines, KEY_ID_VAR)}")
    say(f".env {SECRET_VAR} present: {bool(env_value(lines, SECRET_VAR))}")

    ok, out, err = psql(args, "SELECT 1;")
    if not ok or out.strip() != "1":
        fail("cannot run psql inside the container: " + mask(err.strip())[:300])
    say(f"Database socket connection as {args.db_user}: OK")

    unit_env = service_prop(args, "Environment")
    if SECRET_VAR in unit_env or KEY_ID_VAR in unit_env:
        fail("the systemd unit sets the key directly (Environment=). Editing .env would not "
             "change it. Stop and report this; do not continue.")
    env_files = service_prop(args, "EnvironmentFiles")
    uses_env = env_path in env_files
    say(f"systemd unit loads this .env via EnvironmentFile: {uses_env}")
    if not uses_env:
        fail("the service does not load this .env file. Report EnvironmentFiles: "
             + mask(env_files))
    say(f"Key ID the running service uses now: {running_key_id(args)}")

    ok, out, err = psql(args, "SELECT key_id, active FROM tenant_context_keys ORDER BY created_at;")
    if not ok:
        fail("cannot read tenant_context_keys: " + mask(err.strip())[:300])
    say("tenant_context_keys (key_id | active):\n" + out.strip())

    if args.dry_run:
        say("\nDRY RUN complete. Nothing was changed.")
        return

    say("\n== 2. Generate and activate the new key in PostgreSQL")
    new_id = f"sentinel-dev-{datetime.datetime.now(datetime.timezone.utc):%Y%m%d}-{secrets.token_hex(4)}"
    new_secret = secrets.token_hex(32)
    if not SAFE_ID.match(new_id) or not re.fullmatch(r"[0-9a-f]{64}", new_secret):
        fail("generated values failed validation")
    ok, out, err = psql(args, "\\set ON_ERROR_STOP on\nBEGIN;\n"
                        f"INSERT INTO tenant_context_keys(key_id,secret_hex,active) "
                        f"VALUES('{new_id}','{new_secret}',TRUE);\nCOMMIT;\n")
    if not ok:
        fail("insert failed; .env NOT changed. Error: " + mask(err.strip())[:300])
    say(f"New key activated in database: {new_id}")

    say("\n== 3. Prove the database accepts the new key")
    result = db_check(args, new_id, new_secret)
    say(f"Database check for {new_id}: {result}")
    if result != "accepted":
        fail("new key not accepted by sentinel_set_tenant_context; .env NOT changed, "
             "old keys still active. Report this output.")

    say("\n== 4. Write .env and restart the service")
    write_env(env_path, lines, {KEY_ID_VAR: new_id, SECRET_VAR: new_secret})
    new_secret = None  # drop the reference; it now lives only in .env and the database
    say(f".env updated (mode {oct(os.stat(env_path).st_mode & 0o777)})")
    subprocess.run(["systemctl", "--user", "restart", args.service], check=False)
    if not health(args):
        fail(f"/health/ready did not return 200 on port {args.port} after restart. "
             "Old keys are still active (not revoked). Check: journalctl --user -u "
             f"{args.service} -n 50")
    say(f"/health/ready: 200")
    rid = running_key_id(args)
    say(f"Running service key ID: {rid}")
    if rid != new_id:
        fail("the running service did not pick up the new key ID; old keys NOT revoked.")

    say("\n== 5. Revoke every other key")
    ok, out, err = psql(args, "\\set ON_ERROR_STOP on\n"
                        f"UPDATE tenant_context_keys SET active=FALSE WHERE key_id<>'{new_id}' AND active;\n"
                        "SELECT key_id, active FROM tenant_context_keys ORDER BY created_at;\n")
    if not ok:
        fail("revoke failed: " + mask(err.strip())[:300])
    say("tenant_context_keys (key_id | active):\n" + mask(out.strip()))

    say("\n== 6. Prove old keys are rejected")
    ok, out, _ = psql(args, f"SELECT key_id FROM tenant_context_keys WHERE key_id<>'{new_id}';")
    all_rejected = True
    for old_id in [x for x in out.split() if SAFE_ID.match(x)]:
        r = db_check(args, old_id, None)
        all_rejected &= r == "rejected-key"
        say(f"  {old_id}: {r}")
    say(f"All old keys rejected: {all_rejected}")

    say("\n== DONE" if all_rejected else "\n== FINISHED WITH PROBLEMS (see above)")
    say(f"Active key ID: {new_id}. No key value was printed.")


if __name__ == "__main__":
    main()
