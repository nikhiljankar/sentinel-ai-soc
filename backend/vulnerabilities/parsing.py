"""Pure parsing and validation for scanner reports and the CISA KEV catalog (no I/O).

Every value is validated before it can reach the database: CVE ids must match the
official format, severities come from a fixed set, CVSS is 0.0-10.0 and text fields
are length-bounded with control characters removed. Bad entries are counted and
skipped, never stored.
"""
from __future__ import annotations

import json
import re

SEVERITIES = ("critical", "high", "medium", "low", "unknown")
SEVERITY_SCORE = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 2.0, "unknown": 0.0}
SCANNERS = ("trivy",)
MAX_FINDINGS = 10_000
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ReportError(ValueError):
    """The report is not a readable scanner/KEV document; the message is safe to show."""


def valid_cve(value) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip().upper()
    return value if _CVE.fullmatch(value) else None


def severity(value) -> str:
    value = str(value or "").strip().lower()
    return value if value in SEVERITIES else "unknown"


def text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127).strip()
    return cleaned[:limit]


def cvss_score(vuln: dict) -> float | None:
    """Highest CVSS v3 score from any source in the Trivy CVSS block, else None."""
    scores = []
    block = vuln.get("CVSS")
    if isinstance(block, dict):
        for source in block.values():
            if isinstance(source, dict):
                score = source.get("V3Score")
                if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
                    scores.append(float(score))
    return max(scores) if scores else None


def parse_trivy(report) -> tuple[list[dict], int]:
    """Findings from a Trivy JSON report; returns (unique findings, rejected count)."""
    if not isinstance(report, dict) or not isinstance(report.get("Results", []), list):
        raise ReportError("not a Trivy JSON report (expected an object with 'Results')")
    found, rejected = {}, 0
    for result in report.get("Results") or []:
        vulns = result.get("Vulnerabilities") if isinstance(result, dict) else None
        for vuln in vulns or []:
            if not isinstance(vuln, dict):
                rejected += 1
                continue
            cve = valid_cve(vuln.get("VulnerabilityID"))
            package = text(vuln.get("PkgName"), 256)
            if not cve or not package:
                rejected += 1
                continue
            item = {
                "cve_id": cve, "package": package,
                "installed_version": text(vuln.get("InstalledVersion"), 256),
                "fixed_version": text(vuln.get("FixedVersion"), 256),
                "severity": severity(vuln.get("Severity")),
                "cvss": cvss_score(vuln), "title": text(vuln.get("Title"), 300),
            }
            found[(cve, package)] = item
            if len(found) > MAX_FINDINGS:
                raise ReportError(f"report has more than {MAX_FINDINGS} findings")
    return list(found.values()), rejected


def parse_kev(body: bytes) -> tuple[list[dict], int]:
    """Entries from the CISA KEV JSON feed; returns (entries, rejected count)."""
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise ReportError("CISA KEV returned invalid JSON") from exc
    rows = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ReportError("CISA KEV JSON has no 'vulnerabilities' list")
    entries, rejected = {}, 0
    for row in rows:
        cve = valid_cve(row.get("cveID")) if isinstance(row, dict) else None
        added = row.get("dateAdded") if isinstance(row, dict) else None
        if not cve or not isinstance(added, str) or not _DATE.fullmatch(added):
            rejected += 1
            continue
        entries[cve] = {
            "cve_id": cve, "date_added": added,
            "vendor_project": text(row.get("vendorProject"), 200),
            "product": text(row.get("product"), 200),
            "name": text(row.get("vulnerabilityName"), 300),
            "ransomware_use": "known" if str(row.get("knownRansomwareCampaignUse", "")).lower() == "known" else "unknown",
        }
    return list(entries.values()), rejected


def finding_score(cvss: float | None, sev: str, kev: bool, criticality: str) -> float:
    """Deterministic risk of one open finding (see the W2.2 spec)."""
    base = cvss if cvss is not None else SEVERITY_SCORE.get(sev, 0.0)
    score = base * (2 if kev else 1) * (1.5 if criticality in ("high", "critical") else 1)
    return round(score, 1)


def asset_score(scores: list[float]) -> float:
    return round(max(scores) + 0.1 * len(scores), 1) if scores else 0.0
