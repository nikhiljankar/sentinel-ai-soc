#!/usr/bin/env python3
"""Apply pending SENTINEL AI schema migrations to the live PostgreSQL as sentinel_owner.

WHAT:   Takes a verified backup, makes sure a working sentinel_owner login exists
        (setting a new password only if none works), runs the project's own
        migration command as that owner, and verifies the result.
WHY:    Migrations must run as the restricted owner role, never as the app role
        or the superuser. Nobody knew the owner password, so migrations could
        not be applied properly.
SAFETY: Changes nothing with --dry-run. Prints no password or connection
        string. The owner password goes to PostgreSQL only as a SCRAM-SHA-256
        verifier over stdin (the plain password never reaches the server or its
        logs), and to an owner-only DSN file outside the repository (mode 600).
        The migration subprocess gets a minimal environment and reads that file
        via SENTINEL_POSTGRES_DSN_FILE. Stops at the first failed check.

Usage (on the VM, from the repo root):
  backend/.venv/bin/python tools/migrate_as_owner.py --dry-run
  backend/.venv/bin/python tools/migrate_as_owner.py
"""
import argparse
import base64
import datetime
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.parse
import urllib.request

OWNER = "sentinel_owner"
APP = "sentinel_app"
SECRETISH = re.compile(r"(postgres(?:ql)?://[^:/\s]+:)[^@\s]+@|SCRAM-SHA-256\$\S+|\b[0-9a-fA-F]{64}\b")


def mask(text):
    return SECRETISH.sub(lambda m: (m.group(1) + "<hidden>@") if m.group(1) else "<hidden>", text or "")


def say(msg):
    print(mask(str(msg)), flush=True)


def fail(msg):
    say(f"FAILED: {msg}")
    sys.exit(1)


def psql(args, sql):
    """Run SQL as the container superuser over the local socket (stdin only)."""
    cmd = ["podman", "exec", "-i", args.container, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1",
           "-U", args.superuser, "-d", args.db_name]
    proc = subprocess.run(cmd, input=sql, capture_output=True, text=True)
    return proc.returncode == 0, proc.stdout.strip(), proc.stderr.strip()


def q1(args, sql):
    ok, out, err = psql(args, sql)
    if not ok:
        fail(f"query failed: {mask(err)[:300]}")
    return out


def scram_verifier(password, iterations=4096):
    """SCRAM-SHA-256 verifier in PostgreSQL's stored format (RFC 5802/7677)."""
    salt = secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


def app_target(env_file):
    """Host, port and database of the live app connection (credentials ignored)."""
    dsn = ""
    with open(env_file, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("SENTINEL_POSTGRES_DSN="):
                dsn = line.split("=", 1)[1].strip().strip('"').strip("'")
    if "://" not in dsn:
        fail("SENTINEL_POSTGRES_DSN in .env is missing or not a URL")
    u = urllib.parse.urlsplit(dsn)
    return u.hostname, u.port or 5432, u.path.lstrip("/")


def owner_connect(dsn_file):
    """Return (ok, current_user, current_schema) for the owner DSN, or (False, reason, None)."""
    try:
        import psycopg
    except ImportError:
        fail("psycopg is not installed in this Python; run with backend/.venv/bin/python")
    try:
        with open(dsn_file, encoding="utf-8") as fh:
            dsn = fh.read().strip()
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            row = conn.execute("SELECT current_user, current_schema()").fetchone()
            return True, row[0], row[1]
    except FileNotFoundError:
        return False, "owner DSN file does not exist yet", None
    except Exception as exc:  # noqa: BLE001 - report the class only, never the DSN
        return False, f"{type(exc).__name__}: {mask(str(exc)).splitlines()[0][:200]}", None


def write_private(path, content):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    os.chmod(os.path.dirname(path), 0o700)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content + "\n")
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def health(port):
    url = f"http://127.0.0.1:{port}/health/ready"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status
    except Exception as exc:  # noqa: BLE001
        return getattr(exc, "code", type(exc).__name__)


def function_report(args):
    return q1(args, f"""
        SELECT pg_get_userbyid(p.proowner), p.prosecdef, array_to_string(p.proconfig, ';'),
               has_function_privilege('{APP}', p.oid, 'EXECUTE'),
               EXISTS (SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee = 0)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE p.proname = 'sentinel_bound_collector_metadata' AND n.nspname = 'public';""")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--env-file", default=os.path.expanduser("~/sentinel-ai/.env"))
    p.add_argument("--owner-dsn-file", default=os.path.expanduser("~/.config/sentinel-ai/owner.dsn"))
    p.add_argument("--container", default="sentinel-batch9-postgres")
    p.add_argument("--superuser", default="sentinel_dev")
    p.add_argument("--db-name", default="sentinel_dev")
    p.add_argument("--backup-dir", default=os.path.expanduser("~/sentinel-ai/backups"))
    p.add_argument("--port", default="8000", help="API port for the readiness check")
    p.add_argument("--dry-run", action="store_true", help="read-only checks, change nothing")
    args = p.parse_args()
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, repo)

    say("== 1. Preflight (read-only)")
    from backend.database.migrations import LATEST_SCHEMA_VERSION
    host, port, dbname = app_target(args.env_file)
    say(f"Live database (from .env): host={host} port={port} db={dbname}")
    if dbname != args.db_name:
        fail(f".env database '{dbname}' differs from --db-name '{args.db_name}'")
    if q1(args, "SELECT 1;") != "1":
        fail("superuser socket connection did not answer")
    say(f"Superuser socket connection as {args.superuser}: OK")
    live = int(q1(args, "SELECT COALESCE(MAX(version),0) FROM schema_migrations;"))
    pending = list(range(live + 1, LATEST_SCHEMA_VERSION + 1))
    say(f"Schema version: live={live}, code={LATEST_SCHEMA_VERSION}, pending={pending or 'none'}")
    role = q1(args, f"SELECT rolsuper, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname='{OWNER}';")
    say(f"{OWNER} (superuser|bypassrls|login): {role or 'MISSING'}")
    if role != "f|f|t":
        fail(f"{OWNER} must exist, be NOSUPERUSER and NOBYPASSRLS, and be allowed to log in")
    if q1(args, f"SELECT count(*) FROM pg_namespace WHERE nspname='{OWNER}';") != "0":
        fail(f"a schema named {OWNER} exists; migrations would target it instead of public")
    can_insert = q1(args, f"SELECT has_table_privilege('{OWNER}','public.schema_migrations','INSERT');")
    say(f"{OWNER} can record migrations: {can_insert == 't'}")
    if can_insert != "t":
        fail(f"{OWNER} cannot insert into schema_migrations")
    report = function_report(args)
    say(f"Collector function (owner|secdef|config|app_exec|public_exec): {report or 'not present'}")
    if report and not report.startswith(OWNER + "|"):
        fail(f"the existing function is not owned by {OWNER}; CREATE OR REPLACE would fail")
    ok, who, schema = owner_connect(args.owner_dsn_file)
    say(f"Owner login via {args.owner_dsn_file}: {'OK as ' + who + ', schema ' + str(schema) if ok else who}")
    if ok and (who != OWNER or schema != "public"):
        fail(f"owner DSN connects as {who} with schema {schema}; expected {OWNER} / public")
    say(f"API /health/ready: {health(args.port)}")
    if args.dry_run:
        say("\nDRY RUN complete. Nothing was changed.")
        return
    if not pending:
        say("\nNothing to migrate.")
        return

    say("\n== 2. Verified backup")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(args.backup_dir, mode=0o700, exist_ok=True)
    os.chmod(args.backup_dir, 0o700)
    backup = os.path.join(args.backup_dir, f"pg_pre_v{LATEST_SCHEMA_VERSION}_{stamp}.dump")
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        # Signing-key data never goes into backups (audit F3); after a restore, issue a
        # new key with tools/rotate_tenant_context_key.py (docs/ops/BACKUP_RESTORE.md).
        dump = subprocess.run(["podman", "exec", args.container, "pg_dump", "-U", args.superuser,
                               "-Fc", "--exclude-table-data=tenant_context_keys", args.db_name],
                              stdout=fh, stderr=subprocess.PIPE)
    if dump.returncode != 0 or os.path.getsize(backup) == 0:
        fail("pg_dump failed: " + mask(dump.stderr.decode(errors="replace"))[:300])
    with open(backup, "rb") as fh:
        listing = subprocess.run(["podman", "exec", "-i", args.container, "pg_restore", "--list"],
                                 stdin=fh, capture_output=True)
    entries = sum(1 for line in listing.stdout.decode(errors="replace").splitlines()
                  if line and not line.startswith(";"))
    if listing.returncode != 0 or entries == 0:
        fail("backup verification (pg_restore --list) failed")
    say(f"Backup: {backup} ({os.path.getsize(backup)} bytes, {entries} entries, mode 600)")

    say("\n== 3. Owner login")
    if ok:
        say("Existing owner login works; password unchanged.")
    else:
        password = secrets.token_urlsafe(32)
        ok2, _, err = psql(args, f"ALTER ROLE {OWNER} PASSWORD '{scram_verifier(password)}';\n")
        if not ok2:
            fail("setting the owner password failed: " + mask(err)[:300])
        write_private(args.owner_dsn_file,
                      f"postgresql://{OWNER}:{password}@{host}:{port}/{dbname}")
        password = None
        ok, who, schema = owner_connect(args.owner_dsn_file)
        if not ok or who != OWNER or schema != "public":
            fail(f"new owner login does not work as expected: {who} / {schema}")
        say(f"New owner password set (SCRAM verifier only) and stored in {args.owner_dsn_file} (mode 600).")
        say(f"Owner login check: OK as {who}, schema {schema}")

    say("\n== 4. Run migrations as the owner")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"),
           "SENTINEL_DATABASE_BACKEND": "postgresql",
           "SENTINEL_POSTGRES_DSN_FILE": args.owner_dsn_file,
           "SENTINEL_TRANSPORT_PROFILE": "development"}
    run = subprocess.run([sys.executable, "-m", "backend.database.migrations"], cwd=repo, env=env,
                         capture_output=True, text=True)
    say((run.stdout + run.stderr).strip()[-600:] or "(no output)")
    if run.returncode != 0:
        fail(f"migration command exited {run.returncode}; the backup above is intact")

    say("\n== 5. Verify")
    now = int(q1(args, "SELECT MAX(version) FROM schema_migrations;"))
    say(f"Schema version now: {now} (expected {LATEST_SCHEMA_VERSION})")
    report = function_report(args)
    say(f"Collector function (owner|secdef|config|app_exec|public_exec): {report}")
    expected = f"{OWNER}|t|search_path=pg_catalog, public, pg_temp|t|f"
    status = health(args.port)
    say(f"API /health/ready: {status}")
    good = now == LATEST_SCHEMA_VERSION and report == expected and status == 200
    say("\n== DONE" if good else "\n== FINISHED WITH PROBLEMS (see above)")
    if not good:
        say(f"Expected function report: {expected}")
        sys.exit(1)


if __name__ == "__main__":
    main()
