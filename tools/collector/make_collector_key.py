#!/usr/bin/env python3
"""Create a collector signing key on the machine that will use it (Windows or Linux).

Writes the private key (never leaves this machine) and prints the public key. Register the public
key on the SENTINEL server with:
  backend/.venv/bin/python -m backend.events.workloads --env-file .env create ... --public-key-file <file>
On Windows run it as administrator: the private key file is limited to SYSTEM and Administrators.
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def restrict(path):
    if os.name == "nt":  # owner Administrators; only SYSTEM and Administrators may read it
        for args in (["/inheritance:r"], ["/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"], ["/setowner", "*S-1-5-32-544"]):
            subprocess.run(["icacls", str(path), *args], check=True, capture_output=True)
    else:
        os.chmod(path, 0o600)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--private-key-file", required=True)
    p.add_argument("--public-key-file", required=True)
    args = p.parse_args(argv)
    private_path, public_path = Path(args.private_key_file), Path(args.public_key_file)
    if private_path.exists():
        raise SystemExit(f"{private_path} already exists; not overwriting a key in use")
    private_path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    restrict(private_path)
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    public_path.write_bytes(public)
    sys.stdout.write(public.decode())


if __name__ == "__main__":
    main()
