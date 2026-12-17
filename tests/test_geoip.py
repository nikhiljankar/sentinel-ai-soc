"""H2 part 2: offline IP location / network owner and the database updater."""
import gzip
import http.server
import importlib.util
import threading
from pathlib import Path

import pytest

mmdb_writer = pytest.importorskip("mmdb_writer")
from netaddr import IPSet

from backend.context import geo

ROOT = Path(__file__).resolve().parents[1]


def write_dbs(directory: Path):
    city = mmdb_writer.MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="DBIP-City-Lite")
    city.insert_network(IPSet(["1.1.1.0/24"]), {
        "city": {"names": {"en": "Sydney"}}, "country": {"iso_code": "AU", "names": {"en": "Australia"}},
        "subdivisions": [{"names": {"en": "New South Wales"}}]})
    city.insert_network(IPSet(["8.8.8.0/24"]), {"country": {"iso_code": "US", "names": {"en": "United States"}}})
    asn = mmdb_writer.MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="DBIP-ASN-Lite")
    asn.insert_network(IPSet(["1.1.1.0/24"]), {"autonomous_system_number": 13335,
                                               "autonomous_system_organization": "Cloudflare, Inc."})
    asn.insert_network(IPSet(["8.8.8.0/24"]), {"autonomous_system_number": 15169,
                                               "autonomous_system_organization": "Google LLC"})
    city.to_db_file(str(directory / "city.mmdb"))
    asn.to_db_file(str(directory / "asn.mmdb"))


@pytest.fixture
def geo_env(tmp_path, monkeypatch):
    write_dbs(tmp_path)
    monkeypatch.setenv("SENTINEL_GEOIP_CITY_DB", str(tmp_path / "city.mmdb"))
    monkeypatch.setenv("SENTINEL_GEOIP_ASN_DB", str(tmp_path / "asn.mmdb"))
    geo.reset_cache()
    yield tmp_path
    geo.reset_cache()


def test_lookup_reads_offline_databases(geo_env):
    found = geo.lookup("1.1.1.1")
    assert found == {"country_code": "AU", "country": "Australia", "region": "New South Wales", "city": "Sydney",
                     "asn": 13335, "as_organization": "Cloudflare, Inc.", "attribution": geo.ATTRIBUTION}
    assert geo.lookup("9.9.9.9") is None  # not in the database
    assert geo.lookup("not-an-ip") is None


def test_lookup_is_off_without_databases(monkeypatch):
    monkeypatch.delenv("SENTINEL_GEOIP_CITY_DB", raising=False)
    monkeypatch.delenv("SENTINEL_GEOIP_ASN_DB", raising=False)
    geo.reset_cache()
    assert geo.lookup("1.1.1.1") is None
    monkeypatch.setenv("SENTINEL_GEOIP_CITY_DB", "/nonexistent/city.mmdb")
    geo.reset_cache()
    assert geo.lookup("1.1.1.1") is None  # a missing file never breaks Key facts


def test_key_facts_show_location_for_public_sources_only(api_env, tmp_path, geo_env):
    from test_api_security import auth
    from test_behavior_detection import Sender, _alerts
    client, token, _ = api_env
    sender = Sender(client, tmp_path)
    for attempt in range(5):
        sender.send(f"Failed password for root from 1.1.1.1 port {7000 + attempt} ssh2", attempt * 5)
    sender.send("Failed password for root from 10.0.0.7 port 7100 ssh2", 40)
    alert = _alerts(client, token, "drl_sentinel_auth_bruteforce_source")[0]
    facts = client.get(f"/api/v1/tenants/tenant_default/context/alerts/{alert['alert_id']}",
                       headers=auth(token("subject-a"))).json()
    assert facts["source"]["geo"]["city"] == "Sydney" and facts["source"]["geo"]["as_organization"] == "Cloudflare, Inc."
    internal = next(e for e in client.get("/api/v1/tenants/tenant_default/events", headers=auth(token("subject-a"))).json()["events"]
                    if e["payload"]["extensions"]["source_fields"].get("source.ip") == "10.0.0.7")
    facts = client.get(f"/api/v1/tenants/tenant_default/context/events/{internal['event_id']}",
                       headers=auth(token("subject-a"))).json()
    assert facts["source"]["scope"] == "private" and "geo" not in facts["source"]


def _updater():
    spec = importlib.util.spec_from_file_location("geoip_update", ROOT / "tools/ops/geoip_update.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _serve(directory):
    handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=str(directory), **k)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_updater_installs_verified_files_and_never_replaces_with_bad_ones(tmp_path, monkeypatch):
    updater = _updater()
    source = tmp_path / "mirror"
    source.mkdir()
    write_dbs(source)
    month = updater.months()[0]
    for kind, name in updater.DATABASES.items():
        (source / f"{name}-{month}.mmdb.gz").write_bytes(gzip.compress((source / f"{kind}.mmdb").read_bytes()))
    server = _serve(source)
    try:
        monkeypatch.setattr(updater, "HOST", f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setattr(updater, "UNITS", tmp_path / "units")
        data, runtime = tmp_path / "data", tmp_path / "runtime"
        updater.main(["--no-restart", "--data-dir", str(data), "--runtime-dir", str(runtime)])
        assert (data / "city.mmdb").stat().st_size > 0 and (data / "asn.mmdb").stat().st_size > 0
        assert f"SENTINEL_GEOIP_CITY_DB={data / 'city.mmdb'}" in (runtime / "geoip.env").read_text()
        good = (data / "city.mmdb").read_bytes()
        # A corrupt download must stop the update and leave the installed files untouched.
        (source / f"dbip-city-lite-{month}.mmdb.gz").write_bytes(gzip.compress(b"not a database"))
        with pytest.raises(SystemExit, match="not a valid database"):  # bad file: stop, never install
            updater.main(["--no-restart", "--data-dir", str(data), "--runtime-dir", str(runtime)])
        assert (data / "city.mmdb").read_bytes() == good
    finally:
        server.shutdown()
