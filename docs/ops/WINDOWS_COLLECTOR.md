# Windows endpoint collector (H3.2)

Windows Security, Sysmon and System events go from each Windows machine to SENTINEL over TLS, signed with a
key that is made on the Windows machine itself (only its public half is registered on the server).

## How the pieces fit

| Where | What | Notes |
|---|---|---|
| Ubuntu (user) | `tools/ops/ingest_gateway_setup.py` | separate Caddy service `sentinel-ingest` on `<lan-ip>:8443`: allowed collector IPs only (others 403); only `POST /api/v1/tenants/<t>/events` (≤ 1 MB), `GET /health/ready` and the setup file; everything else 404. Certificate from the local CA. |
| Ubuntu (root, once per collector) | `tools/ops/ingest_root_setup.sh <collector-ip> <lan-ip> 8443` | one ufw rule for that IP only |
| Windows (administrator PowerShell) | setup file served by the entrance, checked by SHA-256 before it runs | Python 3.13 (signature: Python Software Foundation), Sysmon (signature: Microsoft) with `tools/ops/windows/sysmon-config.xml`, audit policy, key, background task as SYSTEM |
| Ubuntu (user) | `backend.events.workloads create ... --public-key-file` | registers the Windows public key; prints the key ID |

## Data and noise
- Collected: logons (type, source IP, computer name, failure reason), runas, account and group changes, lockouts,
  log cleared, services, scheduled tasks, Sysmon process starts (hashes, integrity, parent), Sysmon network connections.
- Skipped: logons of SYSTEM/services/the computer account, loopback connections; Sysmon network events of browsers,
  Defender, svchost, OneDrive (see the Sysmon configuration).

## Operate
- Collector log: `C:\ProgramData\SentinelAI\collector.log` (rotated at 5 MB). Task: `SENTINEL AI Windows collector`.
- Rotate the key: run the setup file's install stage again after deleting `windows-collector.key`, register the new
  public key with `workloads rotate --workload-id ... --public-key-file ...`, then the finish stage with the new key ID.
- Remove: `Unregister-ScheduledTask "SENTINEL AI Windows collector"`; `Sysmon64 -u`; delete `C:\ProgramData\SentinelAI`;
  revoke the key on Ubuntu with `workloads revoke-key`.
