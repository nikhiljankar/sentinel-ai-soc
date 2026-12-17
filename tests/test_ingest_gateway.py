"""H3.2 ingestion entrance builder: argument checks, Caddy rules and the Windows setup file."""
import hashlib
import importlib.util
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("ingest_gateway_setup", _ROOT / "tools" / "ops" / "ingest_gateway_setup.py")
gateway = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gateway)


@pytest.mark.parametrize("args", [
    ["--listen-ip", "0.0.0.0", "--allow", "192.168.159.143"],
    ["--listen-ip", "127.0.0.1", "--allow", "192.168.159.143"],
    ["--listen-ip", "8.8.8.8", "--allow", "192.168.159.143"],
    ["--listen-ip", "192.168.159.142", "--allow", "0.0.0.0"],
    ["--listen-ip", "192.168.159.142", "--allow", "1.1.1.1"],
    ["--listen-ip", "192.168.159.142", "--allow", "not-an-ip"],
    ["--listen-ip", "192.168.159.142", "--allow", "192.168.159.143", "--port", "443"],
    ["--listen-ip", "192.168.159.142", "--allow", "192.168.159.143", "--api", "http://10.0.0.5:8000"],
])
def test_unsafe_arguments_are_refused(args):
    with pytest.raises(SystemExit):
        gateway.main(args + ["--dry-run"])


def test_caddy_rules():
    text = gateway.caddyfile("192.168.159.142", 8443, ["192.168.159.143"], "/c.pem", "/c.key", "http://127.0.0.1:8000", "/www")
    assert "bind 192.168.159.142" in text and "https://192.168.159.142:8443" in text
    assert "@outsider not remote_ip 192.168.159.143" in text and "respond 403" in text
    assert "method POST" in text and gateway.TENANT_PATH in text and "max_size 1MB" in text
    assert text.rstrip().endswith("respond 404\n\t}\n}") or "respond 404" in text.split("handle {")[-1]
    assert "admin off" in text and "/api/*" not in text  # no general API access


def test_tenant_path_pattern():
    import re
    pattern = re.compile(gateway.TENANT_PATH)
    assert pattern.match("/api/v1/tenants/tenant_default/events")
    for bad in ("/api/v1/tenants/tenant_default/alerts", "/api/v1/tenants/../events", "/api/v1/tenants/x/events/1",
                "/api/v1/tenants//events", "/api/v1/tenants/a b/events"):
        assert not pattern.match(bad), bad


def test_windows_setup_file(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    data = gateway.windows_setup("https://192.168.159.142:8443", ca)
    assert data.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM for Windows PowerShell 5.1
    text = data.decode("utf-8-sig")
    assert "\r\n" in text and "\n" not in text.replace("\r\n", "")
    assert '$Api = "https://192.168.159.142:8443"' in text and "__SENTINEL" not in text
    for name in ("windows_collector.py", "ssh_collector.py", "make_collector_key.py", "sysmon-config.xml", "sentinel-ca.pem"):
        assert f'"{name}" = "' in text
    assert "PRIVATE KEY" not in text  # nothing secret is embedded
    assert gateway.windows_setup("https://192.168.159.142:8443", ca) == data  # reproducible fingerprint


def test_windows_command_checks_the_fingerprint():
    digest = hashlib.sha256(b"x").hexdigest().upper()
    command = gateway.windows_command("https://192.168.159.142:8443", digest)
    assert f"-ne '{digest}'" in command and "curl.exe -sSk --fail" in command
    assert "ServerCertificateValidationCallback" not in command
    assert command.index("Get-FileHash") < command.index("-File $f")


def test_sysmon_config_uses_only_schema_4_50_elements():
    # Sysmon rejects the whole configuration if an element is newer than the declared schema
    # (seen on the Windows 10 VM: FileDeleteDetected is schema 4.82+).
    import xml.etree.ElementTree as ET
    root = ET.parse(_ROOT / "tools" / "ops" / "windows" / "sysmon-config.xml").getroot()
    assert root.get("schemaversion") == "4.50"
    allowed = {"ProcessCreate", "FileCreateTime", "NetworkConnect", "ProcessTerminate", "DriverLoad", "ImageLoad",
               "CreateRemoteThread", "RawAccessRead", "ProcessAccess", "FileCreate", "RegistryEvent",
               "FileCreateStreamHash", "PipeEvent", "WmiEvent", "DnsQuery", "FileDelete", "ClipboardChange",
               "ProcessTampering"}
    used = {element.tag for group in root.iter("RuleGroup") for element in group}
    assert used <= allowed, used - allowed


def test_sysmon_config_in_the_setup_file_excludes_only_the_collectors_uploads(tmp_path):
    import base64
    import re
    import xml.etree.ElementTree as ET
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    text = gateway.windows_setup("https://192.168.159.142:8443", ca).decode("utf-8-sig")
    config = base64.b64decode(re.search(r'"sysmon-config.xml" = "([^"]+)"', text)[1]).decode()
    assert "__SENTINEL" not in config
    rule = ET.fromstring(config).find(".//NetworkConnect/Rule")
    assert rule.get("groupRelation") == "and"
    assert {(c.tag, c.text) for c in rule} == {("Image", "python.exe"), ("DestinationIp", "192.168.159.142"), ("DestinationPort", "8443")}
