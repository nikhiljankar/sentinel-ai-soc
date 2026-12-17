#!/usr/bin/env python3
"""Backup + restore drill (security gate S11): prove a live backup really restores.

1. Freeze a read-only snapshot of the live database (it is never changed).
2. pg_dump that exact snapshot to ~/sentinel-ai/backups/ (mode 600, kept).
3. Fingerprint every public table in the same snapshot: rows + md5 of content.
4. Restore the dump into the disposable test container (tools/ops/test_postgres.sh)
   as a new database restore_drill_<time>, and fingerprint it the same way.
5. Compare: schema version, RLS policies, forced-RLS tables, every table's rows
   (except tenant_context_keys, whose rows must be ABSENT from the backup: audit F3)
   and content. Report the restore time (RTO), then drop the restored copy.

Exit 0 = PASS. No secret is printed; the dump holds secrets, so keep it private.

    tools/ops/backup_restore_drill.py            # full drill
    tools/ops/backup_restore_drill.py --keep     # keep restored copy for inspection
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import os
import subprocess
import sys
import time

END = "__SENTINEL_DRILL_END__"
# Holds the tenant-context signing keys: its rows are never written to a backup (audit F3).
SECRET_TABLE = "tenant_context_keys"
TEST_LABEL = "sentinel.disposable-test"


def say(msg=""):
    print(msg, flush=True)


def fail(msg):
    say("FAIL: " + msg)
    sys.exit(1)


def exec_cmd(container, *args):
    return ["podman", "exec", "-i", container, *args]


class Session:
    """One long-lived psql session, so a transaction (and snapshot) stays open."""

    def __init__(self, container, user, db):
        self.proc = subprocess.Popen(
            exec_cmd(container, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", db),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)

    def ask(self, sql):
        self.proc.stdin.write(sql.rstrip() + "\n\\echo " + END + "\n")
        self.proc.stdin.flush()
        rows = []
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            if line == END:
                return rows
            rows.append(line)
        fail("psql session ended: " + self.proc.stderr.read().strip()[:300])

    def close(self):
        try:
            self.proc.stdin.close()
        finally:
            self.proc.wait(timeout=30)


def fingerprint(session):
    tables = session.ask("SELECT quote_ident(tablename) FROM pg_tables WHERE schemaname='public' ORDER BY 1;")
    result = {
        "schema_version": session.ask("SELECT COALESCE(MAX(version),0) FROM public.schema_migrations;")[0],
        "rls_policies": session.ask("SELECT count(*) FROM pg_policies WHERE schemaname='public';")[0],
        "forced_rls_tables": session.ask(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='public' AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity;")[0],
        "functions": session.ask(
            "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public';")[0],
    }
    tables_fp = {}
    for table in tables:
        # COLLATE "C": byte order, identical across glibc (live) and musl (alpine) images.
        row = session.ask(
            f"SELECT count(*) || '|' || md5(COALESCE(string_agg(t::text, E'\\n' ORDER BY t::text COLLATE \"C\"), '')) "
            f"FROM public.{table} t;")[0]
        tables_fp[table] = row
    return result, tables_fp


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, check=False, **kw)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--live-container", default="sentinel-batch9-postgres")
    p.add_argument("--live-superuser", default="sentinel_dev")
    p.add_argument("--live-db", default="sentinel_dev")
    p.add_argument("--test-container", default="sentinel-test-postgres")
    p.add_argument("--test-superuser", default="postgres")
    p.add_argument("--backup-dir", default=os.path.expanduser("~/sentinel-ai/backups"))
    p.add_argument("--keep", action="store_true", help="keep the restored database for inspection")
    args = p.parse_args()
    if args.test_container == args.live_container:
        fail("test and live container must differ")

    say("== 1. Preflight")
    label = run(["podman", "inspect", "--format", "{{index .Config.Labels \"" + TEST_LABEL + "\"}}",
                 args.test_container])
    if label.returncode or label.stdout.strip() != "1":
        fail(f"{args.test_container} is not a running disposable test container; "
             "run tools/ops/test_postgres.sh up")
    test_admin = Session(args.test_container, args.test_superuser, "postgres")
    if test_admin.ask(f"SELECT count(*) FROM pg_database WHERE datname='{args.live_db}';")[0] != "0":
        fail(f"{args.test_container} holds a database named {args.live_db}; refusing to mix with live")
    say(f"Live: {args.live_container}/{args.live_db}  ->  restore target: {args.test_container} (disposable)")

    say("\n== 2. Snapshot + backup (live is read-only)")
    live = Session(args.live_container, args.live_superuser, args.live_db)
    live.ask("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;")
    snapshot = live.ask("SELECT pg_export_snapshot();")[0]
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(args.backup_dir, mode=0o700, exist_ok=True)
    os.chmod(args.backup_dir, 0o700)
    backup = os.path.join(args.backup_dir, f"pg_drill_{stamp}.dump")
    started = time.monotonic()
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        dump = subprocess.run(exec_cmd(args.live_container, "pg_dump", "-U", args.live_superuser, "-Fc",
                                       "--exclude-table-data=" + SECRET_TABLE,
                                       "--snapshot=" + snapshot, args.live_db), stdout=fh, stderr=subprocess.PIPE, check=False)
    if dump.returncode or os.path.getsize(backup) == 0:
        fail("pg_dump failed: " + dump.stderr.decode(errors="replace").strip()[:300])
    backup_seconds = time.monotonic() - started
    sha = hashlib.sha256()
    with open(backup, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            sha.update(chunk)
    digest = sha.hexdigest()
    say(f"Backup: {backup}  {os.path.getsize(backup)} bytes  sha256={digest[:16]}…  {backup_seconds:.1f}s  mode 600")
    live_meta, live_tables = fingerprint(live)
    roles = live.ask("SELECT rolname FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY 1;")
    live.ask("COMMIT;")
    live.close()
    say(f"Live snapshot: {len(live_tables)} tables, {sum(int(v.split('|')[0]) for v in live_tables.values())} rows")

    say("\n== 3. Restore into the disposable container")
    target = f"restore_drill_{stamp.lower()}"
    for role in roles:  # owners/grantees must exist; created NOLOGIN, no password
        test_admin.ask(f"SELECT format('CREATE ROLE %I NOLOGIN', '{role}') WHERE NOT EXISTS "
                       f"(SELECT 1 FROM pg_roles WHERE rolname='{role}') \\gexec")
    test_admin.ask(f'CREATE DATABASE "{target}";')
    started = time.monotonic()
    with open(backup, "rb") as fh:
        restore = subprocess.run(exec_cmd(args.test_container, "pg_restore", "-U", args.test_superuser,
                                          "--exit-on-error", "-d", target), stdin=fh, capture_output=True,
                                 check=False)
    restore_seconds = time.monotonic() - started
    try:
        if restore.returncode:
            fail("pg_restore failed: " + restore.stderr.decode(errors="replace").strip()[:400])
        say(f"Restored into {target} in {restore_seconds:.1f}s")

        say("\n== 4. Compare live snapshot vs restored copy")
        copy = Session(args.test_container, args.test_superuser, target)
        copy_meta, copy_tables = fingerprint(copy)
        copy.close()
        problems = []
        for key, value in live_meta.items():
            same = copy_meta[key] == value
            say(f"{'OK  ' if same else 'DIFF'} {key}: live={value} restored={copy_meta[key]}")
            if not same:
                problems.append(key)
        live_secrets = live_tables.pop(SECRET_TABLE, "0|").split("|")[0]
        copy_secrets = copy_tables.pop(SECRET_TABLE, "0|").split("|")[0]
        if copy_secrets != "0":
            problems.append(SECRET_TABLE)
        say(f"{'OK  ' if copy_secrets == '0' else 'DIFF'} signing keys kept out of the backup: "
            f"live={live_secrets} rows, backup={copy_secrets} rows")
        for table in sorted(set(live_tables) | set(copy_tables)):
            if live_tables.get(table) != copy_tables.get(table):
                problems.append(table)
                say(f"DIFF table {table}: live={live_tables.get(table)} restored={copy_tables.get(table)}")
        same_tables = len(live_tables) - len([t for t in problems if t in live_tables])
        say(f"Tables identical (rows + content md5): {same_tables}/{len(live_tables)}")
    finally:
        if args.keep:
            say(f"Kept restored copy: {args.test_container}/{target}")
        else:
            test_admin.ask(f'DROP DATABASE IF EXISTS "{target}";')
            say(f"Dropped restored copy {target}")
        test_admin.close()

    if problems:
        fail(f"{len(problems)} difference(s): {', '.join(problems[:10])}")
    say(f"\nPASS backup restores identically. Backup {backup_seconds:.1f}s, restore (RTO) {restore_seconds:.1f}s.")


if __name__ == "__main__":
    main()
