"""CISA Known Exploited Vulnerabilities feed: fixed URL, bounded download.

Reuses the hardened downloader of the threat-intel feeds (HTTPS only, redirects
refused, timeout, byte cap). The URL is a code constant; callers cannot pass one.
"""
from __future__ import annotations

from backend.threat_intel.feeds import Feed, FeedError, download
from backend.vulnerabilities.parsing import parse_kev

KEV_FEED = Feed(
    "cisa_kev", "CISA Known Exploited Vulnerabilities",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ("cve",), "CVEs that attackers are known to exploit in the wild.", lambda body: ([], 0),
)

__all__ = ["KEV_FEED", "FeedError", "fetch"]


def fetch(client=None):
    """Download and parse the catalog; raises FeedError or ReportError."""
    return parse_kev(download(KEV_FEED, client=client))
