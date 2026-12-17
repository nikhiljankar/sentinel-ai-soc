#!/usr/bin/env python3
"""Alert and health notifications (H5): Slack, Microsoft Teams, a generic JSON webhook and/or e-mail.

Each cycle (default every 60 s):
  1. new alerts at or above NOTIFY_MIN_SEVERITY are sent, grouped (at most 20 per message), with machine, user,
     source IP and a link to the dashboard; nothing is sent twice, and nothing is skipped: when a delivery fails
     the position is not advanced and the next cycle retries;
  2. collector health: a collector (product + instance) that has sent nothing for NOTIFY_SILENT_MINUTES gets one
     "collector silent" message, and one "back" message when events arrive again.
Every delivery is recorded in the audit trail (notification.sent). Reads alerts and events as a named tenant user
(alerts:read, events:read) through the same verified tenant context as the other operator tools.

Settings file (mode 600; secrets are never printed - only the host of a webhook is shown):
  NOTIFY_WEBHOOK_URL=https://hooks.slack.com/services/...      NOTIFY_WEBHOOK_KIND=slack|teams|json
  NOTIFY_SMTP_HOST=smtp.example.com  NOTIFY_SMTP_PORT=587  NOTIFY_SMTP_USER=...  NOTIFY_SMTP_PASSWORD_FILE=~/.config/...
  NOTIFY_EMAIL_FROM=sentinel@example.com  NOTIFY_EMAIL_TO=soc@example.com,oncall@example.com
  NOTIFY_MIN_SEVERITY=high  NOTIFY_SILENT_MINUTES=30  NOTIFY_DASHBOARD_URL=https://sentinel.test

  backend/.venv/bin/python tools/ops/alert_notifier.py --env-file .env --settings ~/.config/sentinel-ai/notify.env \\
      --tenant tenant_default --as-user grant_user --follow          (--test sends one test message; --dry-run prints)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import smtplib
import ssl
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

ORDER = ["info", "low", "medium", "high", "critical"]
BATCH = 20
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
SEND_ATTEMPTS = 3


class NotifyError(RuntimeError):
    pass


# --- settings --------------------------------------------------------------------------------------
def load_settings(path):
    path = Path(os.path.expanduser(path))
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise SystemExit(f"{path} holds secrets: it must not be readable by group/others (chmod 600)")
    settings = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            settings[key.strip()] = value.strip().strip("'\"")
    return check_settings(settings)


def check_settings(settings):
    out = dict(settings)
    out["NOTIFY_MIN_SEVERITY"] = (settings.get("NOTIFY_MIN_SEVERITY") or "high").lower()
    if out["NOTIFY_MIN_SEVERITY"] not in ORDER:
        raise SystemExit("NOTIFY_MIN_SEVERITY must be one of " + ", ".join(ORDER))
    out["NOTIFY_SILENT_MINUTES"] = int(settings.get("NOTIFY_SILENT_MINUTES") or 30)
    if not 5 <= out["NOTIFY_SILENT_MINUTES"] <= 10080:
        raise SystemExit("NOTIFY_SILENT_MINUTES must be 5..10080")
    out["NOTIFY_DASHBOARD_URL"] = (settings.get("NOTIFY_DASHBOARD_URL") or "https://sentinel.test").rstrip("/")
    url = settings.get("NOTIFY_WEBHOOK_URL")
    if url:
        parts = urlsplit(url)
        if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS):
            raise SystemExit("NOTIFY_WEBHOOK_URL must use https:// (http only to this machine)")
        kind = (settings.get("NOTIFY_WEBHOOK_KIND") or "slack").lower()
        if kind not in ("slack", "teams", "json"):
            raise SystemExit("NOTIFY_WEBHOOK_KIND must be slack, teams or json")
        out["NOTIFY_WEBHOOK_KIND"] = kind
    if settings.get("NOTIFY_SMTP_HOST"):
        if not settings.get("NOTIFY_EMAIL_FROM") or not settings.get("NOTIFY_EMAIL_TO"):
            raise SystemExit("e-mail needs NOTIFY_EMAIL_FROM and NOTIFY_EMAIL_TO")
        out["NOTIFY_SMTP_PORT"] = int(settings.get("NOTIFY_SMTP_PORT") or 587)
    if not url and not settings.get("NOTIFY_SMTP_HOST"):
        raise SystemExit("configure NOTIFY_WEBHOOK_URL and/or NOTIFY_SMTP_HOST")
    return out


def describe_channels(settings):
    """Channel names for logs: the webhook host only, never the secret path or token."""
    names = []
    if settings.get("NOTIFY_WEBHOOK_URL"):
        names.append(f"{settings['NOTIFY_WEBHOOK_KIND']} webhook at {urlsplit(settings['NOTIFY_WEBHOOK_URL']).hostname}")
    if settings.get("NOTIFY_SMTP_HOST"):
        names.append(f"e-mail via {settings['NOTIFY_SMTP_HOST']} to {settings['NOTIFY_EMAIL_TO']}")
    return names


# --- messages --------------------------------------------------------------------------------------
def _clip(text, limit):
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def alert_lines(alerts, dashboard):
    lines = []
    for alert in alerts:
        entities = alert.get("entities") or {}
        where = ", ".join(f"{label} {entities[key]}" for key, label in (("host", "machine"), ("user", "user"),
                                                                         ("source_ip", "from")) if entities.get(key))
        lines.append(f"[{alert['severity'].upper()}] {_clip(alert['title'], 140)}" + (f" — {where}" if where else "")
                     + f" ({alert['detected_at'][:19].replace('T', ' ')} UTC)")
    lines.append(f"Open SENTINEL: {dashboard}/#threat-detection")
    return lines


def subject_for(alerts):
    worst = max(alerts, key=lambda a: ORDER.index(a["severity"]))
    more = f" (+{len(alerts) - 1} more)" if len(alerts) > 1 else ""
    return f"SENTINEL {worst['severity'].upper()}: {_clip(worst['title'], 90)}{more}"


def webhook_body(kind, subject, lines, alerts=None):
    text = subject + "\n" + "\n".join(lines)
    if kind == "slack":
        return {"text": text}
    if kind == "teams":  # Teams incoming webhook / Workflows accept a simple text card
        return {"text": text.replace("\n", "  \n")}
    return {"source": "sentinel-ai", "subject": subject, "lines": lines, "alerts": alerts or []}


# --- delivery --------------------------------------------------------------------------------------
def send_webhook(settings, subject, lines, alerts=None, client=None):
    import httpx
    body = webhook_body(settings["NOTIFY_WEBHOOK_KIND"], subject, lines, alerts)
    last = None
    for attempt in range(SEND_ATTEMPTS):
        try:
            if client is not None:
                response = client.post(settings["NOTIFY_WEBHOOK_URL"], json=body)
            else:
                with httpx.Client(timeout=10, follow_redirects=False) as fresh:
                    response = fresh.post(settings["NOTIFY_WEBHOOK_URL"], json=body)
            if 200 <= response.status_code < 300:
                return
            last = f"HTTP {response.status_code}"
            if response.status_code < 500 and response.status_code != 429:
                break  # a configuration problem: retrying will not help
        except httpx.HTTPError as exc:
            last = type(exc).__name__  # never the URL: it is the secret
        time.sleep(min(2 ** attempt, 5) if client is None else 0)
    raise NotifyError(f"webhook at {urlsplit(settings['NOTIFY_WEBHOOK_URL']).hostname} failed: {last}")


def send_email(settings, subject, lines):
    message = EmailMessage()
    message["Subject"], message["From"] = subject, settings["NOTIFY_EMAIL_FROM"]
    message["To"] = settings["NOTIFY_EMAIL_TO"]
    message.set_content("\n".join(lines) + "\n")
    host, port = settings["NOTIFY_SMTP_HOST"], settings["NOTIFY_SMTP_PORT"]
    password = None
    if settings.get("NOTIFY_SMTP_PASSWORD_FILE"):
        password = Path(os.path.expanduser(settings["NOTIFY_SMTP_PASSWORD_FILE"])).read_text(encoding="utf-8").strip()
    try:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.ehlo()
            if smtp.has_extn("starttls"):
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            elif host not in LOCAL_HOSTS:
                raise NotifyError(f"e-mail server {host} offers no STARTTLS: refusing to send unencrypted")
            if settings.get("NOTIFY_SMTP_USER"):
                smtp.login(settings["NOTIFY_SMTP_USER"], password or "")
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise NotifyError(f"e-mail via {host} failed: {type(exc).__name__}") from exc


def deliver(settings, subject, lines, alerts=None, dry_run=False, client=None):
    if dry_run:
        print("DRY RUN would send:\n  " + subject + "\n  " + "\n  ".join(lines), flush=True)
        return
    if settings.get("NOTIFY_WEBHOOK_URL"):
        send_webhook(settings, subject, lines, alerts, client=client)
    if settings.get("NOTIFY_SMTP_HOST"):
        send_email(settings, subject, lines)


# --- reading SENTINEL ------------------------------------------------------------------------------
def _utc(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def new_alerts(connection, tenant, after, min_severity, after_id="", limit=200):
    """Alerts after the (detected_at, alert_id) position, oldest first: equal timestamps are never skipped."""
    severities = ORDER[ORDER.index(min_severity):]
    rows = connection.execute(
        f"""SELECT alert_id, rule_id, severity, detected_at, rationale_json FROM detection_alerts
            WHERE tenant_id=? AND (detected_at>? OR (detected_at=? AND alert_id>?))
              AND severity IN ({",".join("?" for _ in severities)})
            ORDER BY detected_at, alert_id LIMIT ?""", (tenant, after, after, after_id, *severities, limit)).fetchall()
    alerts = []
    for row in rows:
        try:
            rationale = json.loads(row["rationale_json"] or "{}")
        except ValueError:
            rationale = {}
        alerts.append({"alert_id": row["alert_id"], "rule_id": row["rule_id"], "severity": row["severity"],
                       "detected_at": row["detected_at"], "title": rationale.get("title") or row["rule_id"],
                       "entities": rationale.get("entities") or {}})
    return alerts


def collector_activity(connection, tenant, since):
    """{(product, instance): latest ingested_at} over the look-back period."""
    return {(row["source_product"], row["source_instance_id"]): row["latest"] for row in connection.execute(
        """SELECT source_product, source_instance_id, MAX(ingested_at) AS latest FROM security_events
           WHERE tenant_id=? AND record_kind='normalized' AND ingested_at>=?
           GROUP BY source_product, source_instance_id""", (tenant, since)).fetchall()}


def health_changes(activity, silent, now, minutes):
    """(went_silent, came_back, new silent set) given the latest event time per collector."""
    limit = _utc(now - timedelta(minutes=minutes))
    silent_now = {f"{product}/{instance}" for (product, instance), latest in activity.items() if latest < limit}
    return sorted(silent_now - set(silent)), sorted(set(silent) - silent_now), sorted(silent_now)


# --- state -----------------------------------------------------------------------------------------
def read_state(path):
    try:
        state = json.loads(Path(path).read_text(encoding="utf-8"))
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(path, state):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state), encoding="utf-8")
    os.replace(temporary, path)


# --- one cycle -------------------------------------------------------------------------------------
def cycle(settings, tenant, user, state, now=None, dry_run=False, client=None):
    """Run one notification cycle; returns (new state, error or None). The state covers exactly what was delivered,
    so the caller saves it even after an error: nothing is sent twice and nothing is skipped."""
    from backend.database.connection import get_connection, transaction
    from backend.database.operator_context import operator_principal
    from backend.events.audit import append_event_audit
    now = now or datetime.now(timezone.utc)
    state = dict(state)
    state.setdefault("after", _utc(now - timedelta(minutes=5)))  # first run: no flood of old alerts
    state.setdefault("silent", [])
    principal = operator_principal(tenant, user, ["alerts:read", "events:read"])
    connection = get_connection()
    try:
        with transaction(connection):
            alerts = new_alerts(connection, tenant, state["after"], settings["NOTIFY_MIN_SEVERITY"], state.get("after_id", ""))
            activity = collector_activity(connection, tenant, _utc(now - timedelta(days=7)))
    finally:
        connection.close()
    sent, error = [], None
    try:
        for start in range(0, len(alerts), BATCH):
            batch = alerts[start:start + BATCH]
            deliver(settings, subject_for(batch), alert_lines(batch, settings["NOTIFY_DASHBOARD_URL"]), batch, dry_run, client)
            state["after"], state["after_id"] = batch[-1]["detected_at"], batch[-1]["alert_id"]  # only what was delivered
            sent.append(("alerts", [a["alert_id"] for a in batch]))
        went, back, silent_now = health_changes(activity, state["silent"], now, settings["NOTIFY_SILENT_MINUTES"])
        if went or back:
            lines = ([f"Collector silent for {settings['NOTIFY_SILENT_MINUTES']}+ minutes: {name}" for name in went]
                     + [f"Collector sending again: {name}" for name in back]
                     + [f"Open SENTINEL: {settings['NOTIFY_DASHBOARD_URL']}/#security-operations"])
            subject = (f"SENTINEL health: {len(went)} collector(s) silent" if went else "SENTINEL health: collector(s) back")
            deliver(settings, subject, lines, None, dry_run, client)
            sent.append(("health", went + back))
        state["silent"] = silent_now
    except NotifyError as exc:
        error = exc
    if sent and not dry_run:
        operator_principal(tenant, user, ["alerts:read", "events:read"])  # fresh single-use assertion for the audit write
        connection = get_connection()
        try:
            with transaction(connection):
                for kind, items in sent:
                    append_event_audit(connection, tenant_id=tenant, actor_type="user", actor_id=principal.user_id,
                                       action="notification.sent", resource_type="notification", resource_id=kind,
                                       request_id="notify_" + uuid.uuid4().hex, source_ip=None,
                                       reason=_clip(f"{len(items)} item(s) to {'; '.join(describe_channels(settings))}", 400))
        finally:
            connection.close()
    for kind, items in sent:
        print(f"sent      {kind}: {len(items)} item(s)", flush=True)
    return state, error


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--env-file")
    p.add_argument("--settings", required=True)
    p.add_argument("--tenant", required=True)
    p.add_argument("--as-user", help="PostgreSQL: tenant user holding alerts:read and events:read")
    p.add_argument("--state-file", default=os.path.expanduser("~/.local/state/sentinel-ai/notifier.json"))
    p.add_argument("--follow", action="store_true")
    p.add_argument("--interval", type=int, default=60)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--test", action="store_true", help="send one test message and exit")
    args = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", args.tenant) or not 15 <= args.interval <= 3600:
        raise SystemExit("invalid --tenant or --interval (15..3600)")
    settings = load_settings(args.settings)
    if args.env_file:
        from backend.database.operator_context import apply_settings
        apply_settings([args.env_file])
    print("notifier started: " + "; ".join(describe_channels(settings)), flush=True)
    if args.test:
        deliver(settings, "SENTINEL test notification", ["Notifications are working.",
                                                         f"Open SENTINEL: {settings['NOTIFY_DASHBOARD_URL']}"], dry_run=args.dry_run)
        print("DRY RUN: test message printed, nothing sent" if args.dry_run else "PASS: test notification sent", flush=True)
        return
    while True:
        state, error = cycle(settings, args.tenant, args.as_user, read_state(args.state_file), dry_run=args.dry_run)
        if not args.dry_run:
            write_state(args.state_file, state)  # covers exactly what was delivered
        if error:
            print(f"warning   {error}; will retry", flush=True)
        if not args.follow:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
