#!/usr/bin/env python3
"""Scheduled threat-intelligence feed and CISA KEV synchronisation (H5).

Runs the same service functions as the dashboard buttons ("Sync feed", "Sync KEV"), acting as a named tenant user,
with the same permission checks (threat_intel:manage, vulnerabilities:manage) and audit records. Each run is recorded
as a feed/scan run, visible on the Threat Intelligence and Vulnerabilities pages. Exit code 1 if any sync failed.

  backend/.venv/bin/python tools/ops/feed_sync.py --env-file .env --tenant tenant_default --as-user grant_user
Scheduled daily by tools/ops/install_feed_sync.sh (user systemd timer).
"""
from __future__ import annotations

import argparse
import re
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


def run(tenant, user, feeds, kev=True, feed_client=None, kev_client=None):
    """[(name, result dict or error text, ok)] for each sync, in order."""
    from backend.database.operator_context import OperatorRefused, operator_principal
    from backend.events.errors import EventServiceError
    from backend.threat_intel import service as intel
    from backend.threat_intel.feeds import FEEDS
    from backend.vulnerabilities import service as vulnerabilities
    jobs = [(f"feed {feed_id}", "threat_intel:manage",
             lambda principal, request_id, feed_id=feed_id: intel.sync_feed(
                 principal=principal, feed_id=feed_id, request_id=request_id, source_ip=None, client=feed_client))
            for feed_id in (sorted(FEEDS) if feeds == ["all"] else feeds)]
    if kev:
        jobs.append(("CISA KEV", "vulnerabilities:manage",
                     lambda principal, request_id: vulnerabilities.sync_kev(
                         principal=principal, request_id=request_id, source_ip=None, client=kev_client)))
    results = []
    for name, permission, job in jobs:
        try:
            principal = operator_principal(tenant, user, [permission])  # fresh single-use assertion per job
            result = job(principal, "feedsync_" + uuid.uuid4().hex)
            results.append((name, result, result.get("status") == "succeeded"))
        except (OperatorRefused, EventServiceError) as exc:
            detail = getattr(exc, "detail", None) or str(exc)
            results.append((name, f"refused: {detail}"[:300], False))
    return results


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--env-file")
    p.add_argument("--tenant", required=True)
    p.add_argument("--as-user", help="PostgreSQL: tenant user holding threat_intel:manage and vulnerabilities:manage")
    p.add_argument("--feeds", default="all", help="comma-separated feed ids, or all")
    p.add_argument("--no-kev", action="store_true")
    args = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", args.tenant):
        raise SystemExit("invalid --tenant")
    feeds = [f.strip() for f in args.feeds.split(",") if f.strip()]
    if any(not re.fullmatch(r"all|[a-z0-9_]{1,64}", f) for f in feeds):
        raise SystemExit("invalid --feeds")
    if args.env_file:
        from backend.database.operator_context import apply_settings
        apply_settings([args.env_file])
    failed = 0
    for name, result, ok in run(args.tenant, args.as_user, feeds, kev=not args.no_kev):
        failed += not ok
        if isinstance(result, dict):
            print(f"{'PASS' if ok else 'FAIL'}: {name}: {result.get('status')} stored={result.get('stored')} "
                  f"rejected={result.get('rejected')}" + (f" error={result.get('error')}" if result.get("error") else ""))
        else:
            print(f"FAIL: {name}: {result}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
