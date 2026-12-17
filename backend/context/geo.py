"""Offline IP location and network owner (H2 part 2).

Reads DB-IP Lite (CC BY 4.0) or compatible MaxMind-format (.mmdb) files from local
disk - no IP address is ever sent to an outside service. Configure with
SENTINEL_GEOIP_CITY_DB and SENTINEL_GEOIP_ASN_DB (tools/ops/geoip_update.py sets
them). Without the files, lookups return None and the rest of Key facts works.
Only public addresses are looked up; private and special ranges have no location.
"""
from __future__ import annotations

import os
import threading

ATTRIBUTION = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
_lock = threading.Lock()
_readers: dict[str, tuple[str, object | None]] = {}


def _reader(env_name):
    path = os.environ.get(env_name, "").strip()
    if not path:
        return None
    with _lock:
        cached = _readers.get(env_name)
        if cached and cached[0] == path:
            return cached[1]
        reader = None
        try:
            import maxminddb
            if os.path.isfile(path):
                reader = maxminddb.open_database(path)
        except Exception:  # noqa: BLE001 - a broken or missing file must not break Key facts
            reader = None
        _readers[env_name] = (path, reader)
        return reader


def _name(record, key):
    value = record.get(key) if isinstance(record, dict) else None
    names = value.get("names") if isinstance(value, dict) else None
    return names.get("en") if isinstance(names, dict) else None


def lookup(ip: str) -> dict | None:
    """Location and network owner for a public IP, or None when unknown or not configured."""
    city_db, asn_db = _reader("SENTINEL_GEOIP_CITY_DB"), _reader("SENTINEL_GEOIP_ASN_DB")
    if city_db is None and asn_db is None:
        return None
    result = {}
    try:
        record = city_db.get(ip) if city_db is not None else None
        if isinstance(record, dict):
            country = record.get("country") if isinstance(record.get("country"), dict) else {}
            subdivisions = record.get("subdivisions") or []
            result.update({
                "country_code": country.get("iso_code"),
                "country": _name(record, "country"),
                "region": (subdivisions[0].get("names") or {}).get("en")
                          if subdivisions and isinstance(subdivisions[0], dict) else None,
                "city": _name(record, "city"),
            })
        network = asn_db.get(ip) if asn_db is not None else None
        if isinstance(network, dict):
            result.update({"asn": network.get("autonomous_system_number"),
                           "as_organization": network.get("autonomous_system_organization")})
    except (ValueError, TypeError):
        return None
    result = {key: value for key, value in result.items() if value not in (None, "")}
    return {**result, "attribution": ATTRIBUTION} if result else None


def reset_cache():
    with _lock:
        _readers.clear()
