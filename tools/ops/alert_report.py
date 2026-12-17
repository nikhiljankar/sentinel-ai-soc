#!/usr/bin/env python3
"""Read-only alert report for a time window (attack tests, shift hand-over).

Lists every alert detected in the window: time, severity, rule title, machine, user, source IP and
what happened, grouped by rule with counts. Changes nothing (reads alerts and their events only).

  backend/.venv/bin/python tools/ops/alert_report.py --env-file .env --tenant tenant_default \\
      --as-user grant_user --since 2026-12-16T07:26:00Z [--until ...] [--min-severity low]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

ORDER = ["info", "low", "medium", "high", "critical"]


def _utc(text):
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _fields(payload_json):
    try:
        payload = json.loads(payload_json or "{}")
    except ValueError:
        return {}, {}
    extensions = payload.get("extensions") if isinstance(payload, dict) else None
    fields = extensions.get("source_fields") if isinstance(extensions, dict) else None
    return payload, fields if isinstance(fields, dict) else {}


def _clip(text, width):
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    return text if len(text) <= width else text[:width - 1] + "…"


def report(rows, min_severity="info"):
    floor = ORDER.index(min_severity)
    rows = [r for r in rows if ORDER.index(r["severity"]) >= floor]
    lines = [f"{len(rows)} alerts"]
    groups = OrderedDict()
    for row in sorted(rows, key=lambda r: (-ORDER.index(r["severity"]), r["title"], r["detected_at"])):
        groups.setdefault((row["severity"], row["title"]), []).append(row)
    for (severity, title), items in groups.items():
        lines.append(f"\n[{severity.upper():8}] {title}  x{len(items)}")
        for item in sorted(items, key=lambda r: r["detected_at"])[:6]:
            who = item["user"] or "-"
            lines.append(f"    {item['detected_at'][11:19]}  {_clip(item['host'], 24):24}  user={_clip(who, 14):14} "
                         f"ip={item['ip'] or '-':15}  {_clip(item['what'], 90)}")
        if len(items) > 6:
            lines.append(f"    ... and {len(items) - 6} more")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--env-file")
    p.add_argument("--tenant", required=True)
    p.add_argument("--as-user", help="PostgreSQL: a tenant user ID holding alerts:read and events:read")
    p.add_argument("--since", required=True, help="UTC time, e.g. 2026-12-16T07:26:00Z")
    p.add_argument("--until")
    p.add_argument("--min-severity", default="info", choices=ORDER)
    args = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", args.tenant):
        raise SystemExit("invalid --tenant")
    since = _utc(args.since)
    until = _utc(args.until) if args.until else "9999-12-31T23:59:59.999Z"

    from backend.database.operator_context import OperatorRefused, bind_tenant_context, load_env_file
    if args.env_file:
        load_env_file(args.env_file)
        from backend.database.connection import reset_database_backend
        reset_database_backend()
    try:
        bind_tenant_context(args.tenant, args.as_user, ["alerts:read", "events:read"])
    except OperatorRefused as exc:
        raise SystemExit(f"refused: {exc}")
    from backend.database.connection import get_connection
    connection = get_connection()
    try:
        alerts = connection.execute(
            """SELECT alert_id,rule_id,severity,detected_at,rationale_json,event_id FROM detection_alerts
               WHERE tenant_id=? AND detected_at>=? AND detected_at<=? ORDER BY detected_at LIMIT 2000""",
            (args.tenant, since, until)).fetchall()
        rows = []
        for alert in alerts:
            event = connection.execute(
                """SELECT payload_json,source_instance_id FROM security_events
                   WHERE tenant_id=? AND event_id=? AND record_kind='normalized'""",
                (args.tenant, alert["event_id"])).fetchone()
            payload, fields = _fields(event["payload_json"] if event else None)
            try:
                title = json.loads(alert["rationale_json"] or "{}").get("title") or alert["rule_id"]
            except ValueError:
                title = alert["rule_id"]
            rows.append({"severity": alert["severity"], "title": title, "detected_at": alert["detected_at"],
                         "host": fields.get("host.name") or (event["source_instance_id"] if event else ""),
                         "user": fields.get("user.name") or fields.get("ssh.user"),
                         "ip": fields.get("source.ip"), "what": payload.get("summary") if isinstance(payload, dict) else ""})
    finally:
        connection.close()
    print(f"Alerts detected {since} .. {until if args.until else 'now'} (tenant {args.tenant})")
    print(report(rows, args.min_severity))


if __name__ == "__main__":
    main()
