# Everyday operations (H5)

| What | Tool | Schedule |
|---|---|---|
| Threat-intel feeds (abuse.ch Feodo Tracker, URLhaus) and the CISA KEV catalogue | `tools/ops/feed_sync.py` | daily ~05:23 (± 30 min, catches up after downtime): `bash tools/ops/install_feed_sync.sh --as-user <admin user id>` |
| Alert notifications (high and critical by default) to Slack, Microsoft Teams, a JSON webhook and/or e-mail | `tools/ops/alert_notifier.py` | every 60 s: `bash tools/ops/install_alert_notifier.sh --as-user <admin user id>` |
| Collector health: "collector silent" after N minutes without events, "back" when it resumes | same notifier | every 60 s |
| Read-only alert report for a time window | `tools/ops/alert_report.py` | on demand |

Both tools act as a named tenant user through a verified tenant context (`operator_principal`) and call the same
service functions as the dashboard, with the same permission checks: `threat_intel:manage` + `vulnerabilities:manage`
for feed sync, `alerts:read` + `events:read` for notifications. Runs appear on the Threat Intelligence and
Vulnerabilities pages; every notification is recorded in the audit trail (`notification.sent`).

Notifications: settings in `~/.config/sentinel-ai/notify.env` (mode 600; template:
`bash tools/ops/install_alert_notifier.sh --template`). The webhook URL and SMTP password are secrets: never printed
(logs and audit show only the webhook host). HTTPS / STARTTLS are required except to this machine. Alerts are grouped
(up to 20 per message); a failed delivery is retried next cycle; the position covers exactly what was delivered, so no
alert is skipped or sent twice. The first run starts 5 minutes back, not at the beginning of history.
