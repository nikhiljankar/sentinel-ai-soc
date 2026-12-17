"""Smoke check the exact image under the runtime refresh workflow's controls."""

import os
from pathlib import Path
import sqlite3
import ssl
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from backend.events.kafka_bus import KafkaEventBus
from backend.events.search import OpenSearchEventArchive
from backend.main import app
from backend.security.key_management import VaultTransit


assert os.getuid() == os.getgid() == 10001
assert os.statvfs("/").f_flag & os.ST_RDONLY
status = Path("/proc/self/status").read_text().splitlines()
assert "CapEff:\t0000000000000000" in status
assert "NoNewPrivs:\t1" in status
assert ssl.create_default_context().cert_store_stats()["x509_ca"]
with sqlite3.connect(":memory:") as connection:
    connection.execute("CREATE VIRTUAL TABLE evidence USING fts5(body)")

private_key = Ed25519PrivateKey.generate()
message = b"sentinel-runtime-smoke"
private_key.public_key().verify(private_key.sign(message), message)
assert app.routes
assert all((KafkaEventBus, OpenSearchEventArchive, VaultTransit))

if sys.argv[1] == "minimal-runtime":
    for path in ("/bin/sh", "/usr/bin/apt-get", "/usr/bin/dpkg", "/usr/bin/infocmp",
                 "/usr/bin/mount", "/usr/bin/perl"):
        assert not Path(path).exists(), path
    assert Path("/var/lib/dpkg/status").stat().st_size > 0

print(f"UID/GID {os.getuid()}:{os.getgid()}, read-only root, no capabilities, no-new-privileges")
print(f"Python {sys.version.split()[0]}, {ssl.OPENSSL_VERSION}, "
      f"SQLite {sqlite3.sqlite_version}, libpq {psycopg.pq.version()}")
