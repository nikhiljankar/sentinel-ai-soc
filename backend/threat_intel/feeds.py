"""Built-in free threat feeds: a fixed catalog, a bounded fetcher and parsers.

Security model:
- Feed URLs are code constants. Callers choose a feed ID, never a URL, so the
  API cannot be used to make the server request arbitrary addresses (SSRF).
- HTTPS only, redirects are refused, a total timeout and a byte cap bound
  every download, and at most MAX_FEED_INDICATORS entries are kept.
- Parsers validate every value through indicators.normalize(); bad rows are
  counted and skipped, never stored.
"""
from __future__ import annotations

import csv
import json
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from backend.threat_intel.indicators import IndicatorError, normalize

MAX_FEED_BYTES = 25 * 1024 * 1024
MAX_FEED_INDICATORS = 50_000
TIMEOUT_SECONDS = 30.0
USER_AGENT = "sentinel-ai-threat-intel/1"


class FeedError(RuntimeError):
    """The feed could not be downloaded or parsed; the message is safe to show."""


@dataclass(frozen=True)
class Feed:
    feed_id: str
    name: str
    url: str
    indicator_types: tuple[str, ...]
    description: str
    parser: Callable[[bytes], tuple[list[dict], int]]


def _parse_feodo(body: bytes) -> tuple[list[dict], int]:
    try:
        rows = json.loads(body)
    except ValueError as exc:
        raise FeedError("Feodo Tracker returned invalid JSON") from exc
    if not isinstance(rows, list):
        raise FeedError("Feodo Tracker JSON is not a list")
    out, rejected = [], 0
    for row in rows:
        try:
            value = normalize("ip", row.get("ip_address", "") if isinstance(row, dict) else "")
        except IndicatorError:
            rejected += 1
            continue
        online = str(row.get("status", "")).lower() == "online"
        malware = row.get("malware")
        out.append({"type": "ip", "value": value, "verdict": "malicious",
                    "confidence": 90 if online else 75,
                    "tags": ["botnet-c2"] + ([malware] if isinstance(malware, str) else [])})
    return out, rejected


def _parse_urlhaus(body: bytes) -> tuple[list[dict], int]:
    text = body.decode("utf-8", errors="replace")
    lines = (line for line in text.splitlines() if line and not line.startswith("#"))
    out, rejected = [], 0
    # id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
    for row in csv.reader(lines):
        if len(row) < 7:
            rejected += 1
            continue
        try:
            value = normalize("url", row[2])
        except IndicatorError:
            rejected += 1
            continue
        online = row[3].strip().lower() == "online"
        tags = [t for t in row[6].split(",") if t] + ([row[5]] if row[5] else [])
        out.append({"type": "url", "value": value, "verdict": "malicious",
                    "confidence": 80 if online else 60, "tags": tags})
    return out, rejected


FEEDS: dict[str, Feed] = {
    feed.feed_id: feed for feed in (
        Feed("abusech_feodo", "abuse.ch Feodo Tracker",
             "https://feodotracker.abuse.ch/downloads/ipblocklist.json", ("ip",),
             "Botnet command-and-control server IPs (Emotet, QakBot, Dridex and others).",
             _parse_feodo),
        Feed("abusech_urlhaus", "abuse.ch URLhaus (last 30 days)",
             "https://urlhaus.abuse.ch/downloads/csv_recent/", ("url",),
             "URLs distributing malware, reported in the last 30 days.",
             _parse_urlhaus),
    )
}


def download(feed: Feed, client: httpx.Client | None = None) -> bytes:
    if not feed.url.startswith("https://"):
        raise FeedError("feed URL must be HTTPS")
    owned = client is None
    client = client or httpx.Client(timeout=TIMEOUT_SECONDS, follow_redirects=False,
                                    headers={"User-Agent": USER_AGENT})
    try:
        with client.stream("GET", feed.url) as response:
            if response.status_code != 200:
                raise FeedError(f"{feed.name} answered HTTP {response.status_code}")
            declared = response.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > MAX_FEED_BYTES:
                raise FeedError(f"{feed.name} is larger than {MAX_FEED_BYTES} bytes")
            chunks, size = [], 0
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > MAX_FEED_BYTES:
                    raise FeedError(f"{feed.name} is larger than {MAX_FEED_BYTES} bytes")
                chunks.append(chunk)
            return b"".join(chunks)
    except httpx.HTTPError as exc:
        raise FeedError(f"{feed.name} download failed: {type(exc).__name__}") from exc
    finally:
        if owned:
            client.close()


def parse(feed: Feed, body: bytes) -> tuple[list[dict], int]:
    indicators, rejected = feed.parser(body)
    if len(indicators) > MAX_FEED_INDICATORS:
        rejected += len(indicators) - MAX_FEED_INDICATORS
        indicators = indicators[:MAX_FEED_INDICATORS]
    return indicators, rejected
