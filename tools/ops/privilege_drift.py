#!/usr/bin/env python3
"""Detect (and optionally repair) drift of sentinel_app table privileges against the migrations.

WHAT:  Compares the live database's privileges for the restricted app role with the baseline
       produced by a fresh migration to the current schema (docs/ops/sentinel_app_privileges_v32.txt).
WHY:   Hand-made REVOKEs on the live database broke collector registration, provider setup and
       member provisioning, which all rely on privileges the migrations grant.
SAFETY: Read-only by default. --repair only GRANTs privileges that the migrations define and the
        live database lacks; it never revokes. Extra privileges are reported for review.
        Prints no secrets. Runs SQL as the container superuser over the local socket.

Usage (from ~/sentinel-ai):  python3 tools/ops/privilege_drift.py [--repair]
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

BASELINE = Path(__file__).resolve().parents[2] / "docs" / "ops" / "sentinel_app_privileges_v32.txt"
QUERY = ("SELECT table_name, string_agg(privilege_type, ',' ORDER BY privilege_type) "
         "FROM information_schema.role_table_grants WHERE grantee='sentinel_app' AND table_schema='public' "
         "GROUP BY 1 ORDER BY 1;")
SAFE = re.compile(r"^[a-z_][a-z0-9_]*$")
ALLOWED = {"SELECT", "INSERT", "UPDATE", "DELETE"}


def psql(args, sql):
    cmd = ["podman", "exec", "-i", args.container, "psql", "-X", "-q", "-At", "-F", "|", "-v", "ON_ERROR_STOP=1",
           "-U", args.superuser, "-d", args.db_name]
    proc = subprocess.run(cmd, input=sql, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit("FAILED: " + proc.stderr.strip()[:300])
    return proc.stdout


def parse(text):
    result = {}
    for line in text.strip().splitlines():
        table, _, privileges = line.partition("|")
        result[table] = set(filter(None, privileges.split(",")))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--container", default="sentinel-batch9-postgres")
    p.add_argument("--superuser", default="sentinel_dev")
    p.add_argument("--db-name", default="sentinel_dev")
    p.add_argument("--repair", action="store_true", help="GRANT missing baseline privileges (never revokes)")
    args = p.parse_args()

    expected = parse(BASELINE.read_text())
    live = parse(psql(args, QUERY))
    tables = set(psql(args, "SELECT tablename FROM pg_tables WHERE schemaname='public';").split())
    missing = {t: expected[t] - live.get(t, set()) for t in expected if t in tables and expected[t] - live.get(t, set())}
    extra = {t: live[t] - expected.get(t, set()) for t in live if live[t] - expected.get(t, set())}
    absent = sorted(t for t in expected if t not in tables)
    print(f"baseline tables: {len(expected)}, live tables with app privileges: {len(live)}")
    print("MISSING (granted by migrations, absent live):" if missing else "MISSING: none")
    for table, privs in sorted(missing.items()):
        print(f"  {table}: {','.join(sorted(privs))}")
    print("EXTRA (live has, migrations do not grant) - review, not changed:" if extra else "EXTRA: none")
    for table, privs in sorted(extra.items()):
        print(f"  {table}: {','.join(sorted(privs))}")
    if absent:
        print("tables in baseline but not in this database (schema older?): " + ", ".join(absent))
    if not args.repair or not missing:
        print("No changes made." if not args.repair else "Nothing to repair.")
        return
    statements = []
    for table, privs in sorted(missing.items()):
        if not SAFE.match(table) or not privs <= ALLOWED:
            sys.exit(f"FAILED: unexpected table or privilege in baseline: {table} {privs}")
        statements.append(f'GRANT {", ".join(sorted(privs))} ON TABLE public."{table}" TO sentinel_app;')
    psql(args, "BEGIN;\n" + "\n".join(statements) + "\nCOMMIT;\n")
    after = parse(psql(args, QUERY))
    still = {t for t in missing if expected[t] - after.get(t, set())}
    print(f"Repaired {len(statements)} tables." if not still else f"FAILED to repair: {sorted(still)}")
    sys.exit(1 if still else 0)


if __name__ == "__main__":
    main()
