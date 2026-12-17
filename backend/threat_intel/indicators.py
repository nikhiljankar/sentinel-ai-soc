"""Indicator types, normalization and validation (pure functions, no I/O).

Every indicator value is normalized before it is stored or looked up, so a
feed entry and an event field compare equal only when they really are the
same observable. Invalid values are rejected, never guessed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import urlsplit

TYPES = ("ip", "domain", "url", "sha256", "sha1", "md5")
VERDICTS = ("malicious", "suspicious")
_HEX = {"sha256": 64, "sha1": 40, "md5": 32}
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_SOURCE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")
_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:/+-]{0,63}$")
MAX_URL = 2048


class IndicatorError(ValueError):
    """The value is not a valid indicator of the declared type."""


def normalize(indicator_type: str, value: str) -> str:
    if indicator_type not in TYPES:
        raise IndicatorError("unsupported indicator type")
    if not isinstance(value, str):
        raise IndicatorError("indicator value must be text")
    value = value.strip()
    if not value or len(value) > MAX_URL or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise IndicatorError("indicator value is empty, too long or has control characters")
    if indicator_type == "ip":
        try:
            return ipaddress.ip_address(value).compressed
        except ValueError as exc:
            raise IndicatorError("invalid IP address") from exc
    if indicator_type == "domain":
        return normalize_domain(value)
    if indicator_type == "url":
        parts = urlsplit(value)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise IndicatorError("URL must be http(s) with a host")
        return value
    length = _HEX[indicator_type]
    lowered = value.lower()
    if len(lowered) != length or any(ch not in "0123456789abcdef" for ch in lowered):
        raise IndicatorError(f"{indicator_type} must be {length} hex characters")
    return lowered


def normalize_domain(value: str) -> str:
    value = value.strip().rstrip(".").lower()
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise IndicatorError("invalid domain") from exc
    if not _DOMAIN.fullmatch(value):
        raise IndicatorError("invalid domain")
    return value


def url_host(url: str) -> str | None:
    """Domain of a URL, or None when the host is an IP address or invalid."""
    host = urlsplit(url).hostname
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    try:
        return normalize_domain(host)
    except IndicatorError:
        return None


def clean_source(source: str) -> str:
    source = (source or "").strip().lower()
    if not _SOURCE.fullmatch(source):
        raise IndicatorError("source must be 1-64 chars: a-z 0-9 _ . : -")
    return source


def clean_tags(tags) -> list[str]:
    out = []
    for tag in tags or []:
        if isinstance(tag, str) and _TAG.fullmatch(tag.strip()) and tag.strip() not in out:
            out.append(tag.strip())
        if len(out) == 16:
            break
    return out


def indicator_id(tenant_id: str, indicator_type: str, value: str, source: str) -> str:
    material = "\x00".join((tenant_id, indicator_type, value, source)).encode("utf-8")
    return "tin_" + hashlib.sha256(material).hexdigest()[:32]
