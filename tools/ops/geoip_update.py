#!/usr/bin/env python3
"""Install or refresh the offline IP location databases (H2 part 2).

WHAT: downloads DB-IP Lite "IP to City" and "IP to ASN" (free, CC BY 4.0, monthly) from
      the fixed host download.db-ip.com over HTTPS, checks size and that each file opens
      and answers a lookup, then atomically replaces ~/.local/share/sentinel-ai/geoip/*.mmdb.
      Writes geoip.env and a systemd drop-in so the API reads the files; restarts the API.
WHY:  location and network owner of public IPs in Key facts, without sending any IP to an
      outside service at lookup time.
SAFETY: --dry-run only reports. Old files are kept if anything fails. Prints no secrets.

  backend/.venv/bin/python tools/ops/geoip_update.py [--dry-run] [--no-restart]
"""
from __future__ import annotations

import argparse
import datetime
import gzip
import os
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path

HOST = "https://download.db-ip.com/free"
DATA = Path.home() / ".local" / "share" / "sentinel-ai" / "geoip"
RUNTIME = Path.home() / ".local" / "state" / "sentinel-ai" / "runtime"
UNITS = Path.home() / ".config" / "systemd" / "user"
MAX_BYTES = 200 * 1024 * 1024
DATABASES = {"city": "dbip-city-lite", "asn": "dbip-asn-lite"}


def say(message):
    print(message, flush=True)


def months():
    today = datetime.datetime.now(datetime.UTC).date()
    previous = (today.replace(day=1) - datetime.timedelta(days=1))
    return [today.strftime("%Y-%m"), previous.strftime("%Y-%m")]


def download(url, dest):
    request = urllib.request.Request(url, headers={"User-Agent": "sentinel-ai-geoip/1"})
    with urllib.request.urlopen(request, timeout=120) as response, open(dest, "wb") as fh:
        if response.status != 200:
            raise OSError(f"HTTP {response.status}")
        total = 0
        while chunk := response.read(1 << 20):
            total += len(chunk)
            if total > MAX_BYTES:
                raise OSError("download larger than the size cap")
            fh.write(chunk)


def fetch(kind, workdir):
    import maxminddb
    for month in months():
        url = f"{HOST}/{DATABASES[kind]}-{month}.mmdb.gz"
        packed, unpacked = workdir / f"{kind}.mmdb.gz", workdir / f"{kind}.mmdb"
        try:
            download(url, packed)
        except OSError as error:
            say(f"   {DATABASES[kind]}-{month}: not available ({error})")
            continue
        with gzip.open(packed, "rb") as source, open(unpacked, "wb") as target:
            copied = 0
            while chunk := source.read(1 << 20):
                copied += len(chunk)
                if copied > MAX_BYTES * 3:
                    raise SystemExit("FAILED: unpacked database larger than expected; nothing replaced")
                target.write(chunk)
        try:
            with maxminddb.open_database(str(unpacked)) as reader:
                if not reader.get("8.8.8.8"):
                    raise SystemExit(f"FAILED: {kind} database does not answer lookups; nothing replaced")
                built = datetime.datetime.fromtimestamp(reader.metadata().build_epoch, datetime.UTC).date()
        except (maxminddb.InvalidDatabaseError, ValueError) as error:
            raise SystemExit(f"FAILED: {kind} download is not a valid database; nothing replaced") from error
        say(f"   {DATABASES[kind]}-{month}: {unpacked.stat().st_size // (1024 * 1024)} MB, built {built}")
        return unpacked
    raise SystemExit(f"FAILED: no {kind} database could be downloaded; nothing replaced")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--no-restart", action="store_true")
    p.add_argument("--data-dir", default=str(DATA))
    p.add_argument("--runtime-dir", default=str(RUNTIME))
    args = p.parse_args(argv)
    data, runtime = Path(args.data_dir), Path(args.runtime_dir)
    say("== 1. Download and verify (DB-IP Lite, CC BY 4.0)")
    if args.dry_run:
        for name in DATABASES.values():
            say(f"   would download {HOST}/{name}-{months()[0]}.mmdb.gz (fallback {months()[1]})")
        say("\nDRY RUN complete. Nothing was changed.")
        return
    with tempfile.TemporaryDirectory() as tmp:
        files = {kind: fetch(kind, Path(tmp)) for kind in DATABASES}
        say("== 2. Install (atomic replace)")
        data.mkdir(parents=True, exist_ok=True)
        for kind, path in files.items():
            target = data / f"{kind}.mmdb"
            staged = data / f".{kind}.mmdb.new"
            shutil.copyfile(path, staged)
            os.chmod(staged, 0o644)
            os.replace(staged, target)
            say(f"   {target}")
    say("== 3. API settings")
    runtime.mkdir(parents=True, exist_ok=True)
    env = runtime / "geoip.env"
    env.write_text(f"SENTINEL_GEOIP_CITY_DB={data / 'city.mmdb'}\nSENTINEL_GEOIP_ASN_DB={data / 'asn.mmdb'}\n")
    drop_in = UNITS / "sentinel-ai.service.d" / "30-geoip.conf"
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text(f"[Service]\nEnvironmentFile={env}\n")
    say(f"   {env.name} + {drop_in.name}")
    if not args.no_restart:
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "--user", "restart", "sentinel-ai.service"], check=True)
        say("   API restarted")
    say("\nDONE. Location and network owner now appear in Key facts for public IPs.")


if __name__ == "__main__":
    main()
