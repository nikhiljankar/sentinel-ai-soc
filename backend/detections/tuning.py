"""Per-tenant detection tuning (H2b): rule settings, exceptions and suppression.

Platform rules stay code constants (identical for all tenants). A tenant may
  - disable a rule or override its alert severity,
  - change a behavior rule's threshold and window,
  - suppress repeats: hits with the same values of chosen fields inside a window
    join the open alert (as an extra finding) instead of opening a new one,
  - add exceptions: never alert a rule (or all rules) for a field value, with a
    reason and a mandatory expiry.
Detection reads these inside the event's tenant (collector context: read-only).
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, replace

from backend.detections.rules import SEVERITIES

# Fields tuning may refer to: stable, namespaced event fields analysts know.
TUNABLE_FIELDS = ("source.ip", "destination.ip", "user.name", "ssh.user", "host.name",
                  "idp.client", "process.name", "process.executable", "file.hash.sha256")
IP_FIELDS = ("source.ip", "destination.ip")
THRESHOLD_KINDS = ("threshold", "success_after_failures", "user_multi_source", "admin_fanout")
MAX_EXCEPTION_DAYS = 90


@dataclass(frozen=True)
class RuleSetting:
    enabled: bool = True
    severity: str | None = None
    threshold: int | None = None
    window_seconds: int | None = None
    suppress_fields: tuple[str, ...] = ()
    suppress_window_seconds: int | None = None


@dataclass(frozen=True)
class Tuning:
    settings: dict
    exceptions: tuple

    def setting(self, rule_id) -> RuleSetting:
        """The tenant's setting; without its own suppression, the platform's default grouping applies."""
        setting = self.settings.get(rule_id, RuleSetting())
        if not setting.suppress_fields:
            from backend.detections.rules import DEFAULT_GROUPING
            default = DEFAULT_GROUPING.get(rule_id)
            if default:
                setting = replace(setting, suppress_fields=default[0], suppress_window_seconds=default[1])
        return setting

    def apply(self, rule):
        setting = self.setting(rule.rule_id)
        return replace(rule, alert_severity=setting.severity) if setting.severity else rule

    def apply_spec(self, rule_id, spec):
        setting = self.setting(rule_id)
        if spec.kind not in THRESHOLD_KINDS:
            return spec
        return replace(spec, threshold=setting.threshold or spec.threshold,
                       window_seconds=setting.window_seconds or spec.window_seconds)

    def exception_for(self, rule_id, payload):
        fields = _fields(payload)
        for item in self.exceptions:
            if item["rule_id"] not in ("*", rule_id):
                continue
            observed = fields.get(item["field"])
            if observed is None and item["field"] == "user.name":
                observed = fields.get("ssh.user")  # "this user" means any source's user field
            if observed is None:
                continue
            if item["match_type"] == "eq" and str(observed) == item["value"]:
                return item["exception_id"]
            if item["match_type"] == "cidr":
                try:
                    if ipaddress.ip_address(str(observed)) in ipaddress.ip_network(item["value"], strict=False):
                        return item["exception_id"]
                except ValueError:
                    continue
        return None

    def suppression_key(self, rule_id, payload):
        setting = self.setting(rule_id)
        if not setting.suppress_fields or not setting.suppress_window_seconds:
            return None
        fields = _fields(payload)
        values = [f"{name}={fields.get(name)}" for name in setting.suppress_fields]
        return "|".join(values)[:500]


def _fields(payload):
    extensions = payload.get("extensions") if isinstance(payload, dict) else None
    fields = extensions.get("source_fields") if isinstance(extensions, dict) else None
    return fields if isinstance(fields, dict) else {}


def load(connection, tenant_id, now_text) -> Tuning:
    settings = {}
    for row in connection.execute(
            """SELECT rule_id,enabled,severity,threshold,window_seconds,suppress_fields,suppress_window_seconds
               FROM detection_rule_settings WHERE tenant_id=?""", (tenant_id,)).fetchall():
        settings[row["rule_id"]] = RuleSetting(
            enabled=bool(row["enabled"]), severity=row["severity"], threshold=row["threshold"],
            window_seconds=row["window_seconds"],
            suppress_fields=tuple(json.loads(row["suppress_fields"] or "[]")),
            suppress_window_seconds=row["suppress_window_seconds"])
    exceptions = tuple(dict(row) for row in connection.execute(
        """SELECT exception_id,rule_id,field,match_type,value FROM detection_exceptions
           WHERE tenant_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY exception_id""",
        (tenant_id, now_text)).fetchall())
    return Tuning(settings, exceptions)


def validate_setting(rule, spec, change) -> RuleSetting:
    """Build a RuleSetting from a requested change; raises ValueError with a clear message."""
    severity = change.get("severity")
    if severity is not None and severity not in SEVERITIES:
        raise ValueError("severity must be one of " + ", ".join(SEVERITIES))
    threshold, window = change.get("threshold"), change.get("window_seconds")
    if (threshold is not None or window is not None) and (spec is None or spec.kind not in THRESHOLD_KINDS):
        raise ValueError(f"{rule.rule_id} has no threshold or window to change")
    if threshold is not None and not 2 <= threshold <= 1000:
        raise ValueError("threshold must be between 2 and 1000")
    if window is not None and not 60 <= window <= 86400:
        raise ValueError("window_seconds must be between 60 and 86400")
    fields = tuple(change.get("suppress_fields") or ())
    unknown = [name for name in fields if name not in TUNABLE_FIELDS]
    if unknown:
        raise ValueError("unsupported suppression fields: " + ", ".join(unknown))
    if len(set(fields)) != len(fields) or len(fields) > 4:
        raise ValueError("suppression uses 1 to 4 distinct fields")
    suppress_window = change.get("suppress_window_seconds")
    if bool(fields) != bool(suppress_window):
        raise ValueError("suppression needs both fields and a window")
    if suppress_window is not None and not 60 <= suppress_window <= 86400:
        raise ValueError("suppress_window_seconds must be between 60 and 86400")
    return RuleSetting(enabled=bool(change.get("enabled", True)), severity=severity, threshold=threshold,
                       window_seconds=window, suppress_fields=fields, suppress_window_seconds=suppress_window)


def validate_exception(field, match_type, value):
    if field not in TUNABLE_FIELDS:
        raise ValueError("field must be one of " + ", ".join(TUNABLE_FIELDS))
    if match_type == "cidr":
        if field not in IP_FIELDS:
            raise ValueError("cidr exceptions apply to IP fields only")
        network = ipaddress.ip_network(value.strip(), strict=False)  # ValueError on bad input
        if network.prefixlen < (16 if network.version == 4 else 48):
            raise ValueError("cidr exceptions may cover at most a /16 (IPv4) or /48 (IPv6)")
        return str(network)
    if match_type != "eq":
        raise ValueError("match_type must be eq or cidr")
    value = value.strip()
    if not value or len(value) > 256 or any(ord(ch) < 32 for ch in value):
        raise ValueError("value must be 1-256 printable characters")
    if field in IP_FIELDS:
        return ipaddress.ip_address(value).compressed
    return value
