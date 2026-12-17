"""W2.2 vulnerability management: parsing, KEV download safety, API security, re-scan, risk."""
import sqlite3

import httpx
import pytest
from test_api_security import auth

from backend.threat_intel import feeds
from backend.vulnerabilities import kev, service
from backend.vulnerabilities.parsing import (
    ReportError,
    asset_score,
    finding_score,
    parse_kev,
    parse_trivy,
)

BASE = "/api/v1/tenants/tenant_default/vulnerabilities"


def vuln(cve, pkg="openssl", sev="HIGH", score=None, fixed="3.0.9"):
    item = {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "3.0.1",
            "FixedVersion": fixed, "Severity": sev, "Title": f"{cve} in {pkg}"}
    if score is not None:
        item["CVSS"] = {"nvd": {"V3Score": score}, "redhat": {"V3Score": score - 1}}
    return item


def report(*vulns):
    return {"ArtifactName": "web-01", "Results": [{"Target": "os", "Vulnerabilities": list(vulns)}]}


# ---------- pure parsing and scoring ----------

def test_trivy_parser_validates_and_deduplicates():
    findings, rejected = parse_trivy(report(
        vuln("CVE-2024-0001", score=9.8), vuln("cve-2024-0001", score=9.8),  # duplicate, lower case
        vuln("GHSA-xxxx-yyyy-zzzz"), vuln("CVE-24-1"), {"PkgName": "x"}, "junk",
        vuln("CVE-2023-12345", pkg="zlib\x00evil", sev="weird"),
    ))
    assert [(f["cve_id"], f["package"], f["cvss"]) for f in findings] == [
        ("CVE-2024-0001", "openssl", 9.8), ("CVE-2023-12345", "zlibevil", None)]
    assert findings[1]["severity"] == "unknown" and rejected == 4


@pytest.mark.parametrize("bad", [[], "x", {"Results": "nope"}])
def test_trivy_parser_rejects_non_reports(bad):
    with pytest.raises(ReportError):
        parse_trivy(bad)


def test_kev_parser_and_scores():
    body = (b'{"vulnerabilities":[{"cveID":"CVE-2024-0001","dateAdded":"2024-05-01",'
            b'"vendorProject":"OpenSSL","knownRansomwareCampaignUse":"Known"},'
            b'{"cveID":"bad","dateAdded":"2024-05-01"},{"cveID":"CVE-2024-0002","dateAdded":"May 1"}]}')
    entries, rejected = parse_kev(body)
    assert [(e["cve_id"], e["ransomware_use"]) for e in entries] == [("CVE-2024-0001", "known")]
    assert rejected == 2
    with pytest.raises(ReportError):
        parse_kev(b"not json")
    assert finding_score(9.8, "critical", True, "high") == 29.4
    assert finding_score(None, "medium", False, "low") == 5.0
    assert asset_score([29.4, 5.0]) == 29.6 and asset_score([]) == 0.0


def test_kev_download_is_fixed_https_and_bounded(monkeypatch):
    assert kev.KEV_FEED.url == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def client(handler):
        return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    with pytest.raises(kev.FeedError, match="HTTP 301"):
        kev.fetch(client(lambda r: httpx.Response(301, headers={"Location": "http://10.0.0.1/"})))
    monkeypatch.setattr(feeds, "MAX_FEED_BYTES", 10)
    with pytest.raises(kev.FeedError, match="larger than"):
        kev.fetch(client(lambda r: httpx.Response(200, content=b"x" * 11)))


# ---------- API ----------

def _asset(client, token, name="web-01", criticality="high"):
    response = client.post("/api/v1/tenants/tenant_default/assets", headers=auth(token("subject-a")),
                           json={"asset_type": "server", "name": name, "criticality": criticality})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _import(client, token, asset_id, body, subject="subject-a", tenant="tenant_default"):
    return client.post(f"/api/v1/tenants/{tenant}/vulnerabilities/import", headers=auth(token(subject), tenant),
                       json={"asset_id": asset_id, "scanner": "trivy", "report": body})


def _kev(monkeypatch, *cves):
    monkeypatch.setattr(service.kev, "fetch", lambda client=None: (
        [{"cve_id": c, "date_added": "2024-05-01", "vendor_project": "", "product": "", "name": "",
          "ransomware_use": "unknown"} for c in cves], 0))


def test_import_rescan_kev_and_risk_ranking(api_env, monkeypatch):
    client, token, database_path = api_env
    web, db = _asset(client, token, "web-01", "high"), _asset(client, token, "db-01", "low")
    first = _import(client, token, web, report(vuln("CVE-2024-0001", score=9.8), vuln("CVE-2024-0002", pkg="zlib", sev="MEDIUM")))
    assert first.status_code == 201, first.text
    assert (first.json()["total"], first.json()["new"], first.json()["fixed"]) == (2, 2, 0)
    assert _import(client, token, db, report(vuln("CVE-2024-0003", score=7.5))).status_code == 201

    _kev(monkeypatch, "CVE-2024-0001")
    synced = client.post(BASE + "/kev/sync", headers=auth(token("subject-a"))).json()
    assert synced["status"] == "succeeded" and synced["stored"] == 1

    ranked = client.get(BASE + "/assets", headers=auth(token("subject-ro"))).json()["assets"]
    assert [a["asset_name"] for a in ranked] == ["web-01", "db-01"]
    assert ranked[0]["risk"] == 29.6 and ranked[0]["kev"] == 1 and ranked[1]["risk"] == 7.6
    findings = client.get(BASE, headers=auth(token("subject-ro"))).json()
    assert findings["items"][0]["cve_id"] == "CVE-2024-0001" and findings["items"][0]["kev"] is True
    assert client.get(BASE, params={"kev": "true"}, headers=auth(token("subject-a"))).json()["total"] == 1

    # Re-scan: CVE-2024-0002 was patched, a new one appeared.
    rescan = _import(client, token, web, report(vuln("CVE-2024-0001", score=9.8), vuln("CVE-2024-0009", pkg="curl")))
    assert (rescan.json()["new"], rescan.json()["fixed"]) == (1, 1)
    fixed = client.get(BASE, params={"status": "fixed"}, headers=auth(token("subject-a"))).json()["items"]
    assert [f["cve_id"] for f in fixed] == ["CVE-2024-0002"] and fixed[0]["fixed_at"]
    # It comes back: reopened, not duplicated.
    again = _import(client, token, web, report(vuln("CVE-2024-0001", score=9.8), vuln("CVE-2024-0002", pkg="zlib")))
    assert (again.json()["new"], again.json()["fixed"]) == (1, 1)
    web_open = client.get(BASE, params={"asset_id": web}, headers=auth(token("subject-a"))).json()
    assert sorted(f["cve_id"] for f in web_open["items"]) == ["CVE-2024-0001", "CVE-2024-0002"]

    summary = client.get(BASE + "/summary", headers=auth(token("subject-ro"))).json()
    assert summary["open_total"] == 3 and summary["open_kev"] == 1 and summary["kev_catalog_size"] == 1
    assert {r["kind"] for r in summary["recent_runs"]} == {"scan", "kev_sync"}
    with sqlite3.connect(database_path) as conn:
        actions = [row[0] for row in conn.execute(
            "SELECT action FROM audit_events WHERE action LIKE 'vulnerability.%'")]
    assert actions.count("vulnerability.scan.imported") == 4 and "vulnerability.kev.synced" in actions


def test_permissions_validation_and_tenant_isolation(api_env, monkeypatch):
    client, token, _ = api_env
    web = _asset(client, token)
    body = report(vuln("CVE-2024-0001"))
    assert _import(client, token, web, body, subject="subject-ro").status_code == 403
    assert client.post(BASE + "/kev/sync", headers=auth(token("subject-ro"))).status_code == 403
    assert _import(client, token, "ast_missing", body).status_code == 404
    assert _import(client, token, "asset_b", body).status_code == 404  # tenant_b's asset
    assert _import(client, token, web, {"not": "trivy", "Results": 3}).status_code == 422
    extra = client.post(BASE + "/import", headers=auth(token("subject-a")),
                        json={"asset_id": web, "scanner": "nessus", "report": body})
    assert extra.status_code == 422
    assert _import(client, token, "asset_b", body, subject="subject-b", tenant="tenant_b").status_code == 201
    assert client.get(BASE, headers=auth(token("subject-a"))).json()["total"] == 0
    assert client.get("/api/v1/tenants/tenant_b/vulnerabilities", headers=auth(token("subject-a"))).status_code in (403, 404)

    def broken(client=None):
        raise kev.FeedError("CISA Known Exploited Vulnerabilities answered HTTP 503")
    monkeypatch.setattr(service.kev, "fetch", broken)
    failed = client.post(BASE + "/kev/sync", headers=auth(token("subject-a"))).json()
    assert failed["status"] == "failed" and "503" in failed["error"]
