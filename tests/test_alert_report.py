"""Read-only alert report: grouping, ordering, filtering and the full command against an API test DB."""
import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location("alert_report", Path(__file__).resolve().parents[1] / "tools" / "ops" / "alert_report.py")
alert_report = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(alert_report)


def _row(severity, title, at, **extra):
    return {"severity": severity, "title": title, "detected_at": f"2026-12-16T07:{at}.000Z",
            "host": "vm", "user": "labvictim", "ip": "192.168.159.145", "what": "x", **extra}


def test_groups_by_rule_most_severe_first_and_filters():
    text = alert_report.report([_row("info", "Auth failure", "26:50"), _row("critical", "Success after failures", "27:10"),
                                _row("high", "Brute force", "27:00"), _row("high", "Brute force", "27:05")])
    assert text.splitlines()[0] == "4 alerts"
    assert text.index("Success after failures") < text.index("Brute force  x2") < text.index("Auth failure")
    assert "Auth failure" not in alert_report.report([_row("info", "Auth failure", "26:50")], "low")


def test_report_command_reads_the_window(api_env, tmp_path, capsys):
    from test_windows_collector import test_windows_events_through_the_api
    test_windows_events_through_the_api(api_env, tmp_path)
    alert_report.main(["--tenant", "tenant_default", "--since", "2000-01-01T00:00:00Z", "--min-severity", "high"])
    out = capsys.readouterr().out
    assert "Credential dumping (LSASS)" in out and "[CRITICAL]" in out and "Authentication login failure" not in out


def test_times_are_normalised_to_utc():
    assert alert_report._utc("2026-12-16T09:26:00+02:00") == "2026-12-16T07:26:00.000Z"
