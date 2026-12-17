#!/usr/bin/env bash
# SENTINEL AI - read-only VM security checks (audit items S4, S10, F1).
# Prints no secret values. Changes nothing.
# Usage (on the VM, from the repo root):  bash tools/vm_security_checks.sh
set -u
C=${PG_CONTAINER:-sentinel-batch9-postgres}
DB=${PG_DB:-sentinel_dev}
SU=${PG_SUPERUSER:-sentinel_dev}
q() { podman exec -i "$C" psql -X -At -U "$SU" -d "$DB" -c "$1" 2>&1; }

echo "== S4: which database role does the live app connect as?"
python3 - <<'EOF'
import re, urllib.parse
dsn = ""
for line in open(".env", encoding="utf-8"):
    if line.startswith("SENTINEL_POSTGRES_DSN="):
        dsn = line.split("=", 1)[1].strip().strip('"').strip("'")
if not dsn:
    print("SENTINEL_POSTGRES_DSN not set in .env")
elif "://" in dsn:
    u = urllib.parse.urlsplit(dsn)
    print(f"user={u.username} host={u.hostname} port={u.port} db={u.path.lstrip('/')}")
else:
    parts = dict(p.split("=", 1) for p in dsn.split() if "=" in p)
    print("user={} host={} port={} db={}".format(parts.get("user"), parts.get("host"),
          parts.get("port"), parts.get("dbname")))
EOF
echo "-- role attributes (superuser? bypass RLS?):"
q "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname IN ('sentinel_app','sentinel_owner','$SU') ORDER BY 1;"

echo
echo "== F1: does the collector function used by event ingestion exist?"
q "SELECT count(*) AS found FROM pg_proc WHERE proname='sentinel_bound_collector_metadata';"
echo "-- latest schema migration version:"
q "SELECT max(version) FROM schema_migrations;"

echo
echo "== S10: which addresses are services listening on? (0.0.0.0 or * = reachable from network)"
ss -tlnH 2>/dev/null | awk '{print $4}' | grep -E ':(8000|8001|55432|5432|9092|19092|9200|9600|5173)$' | sort -u
echo "-- container port mappings:"
podman ps --format '{{.Names}}  {{.Ports}}'

echo
echo "== Recent tenant-context / ingestion errors in the service log (count only, last 24h):"
journalctl --user -u sentinel-ai --since "-24h" 2>/dev/null | grep -ciE "tenant context|sentinel_bound_collector_metadata|persistence unavailable" || true
echo
echo "Done. Nothing was changed."
