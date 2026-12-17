# SENTINEL AI

A multi-tenant security operations (SOC/SIEM) platform: it collects security
events from Linux, Windows and the network, detects attacks with rules and
behaviour analytics, groups related alerts into attack stories, and gives
analysts one web console to investigate and respond.

## Features

**Collection.** Signed collectors (Ed25519) send events through a TLS ingest gateway.
- Linux: SSH logins, auditd (process execution, file and privilege changes)
- Windows: Sysmon, Security, System and Defender logs
- Network: Suricata IDS (alerts, flows, DNS, TLS), with port-scan, beaconing
  and lateral-movement detection
- Identity: Keycloak login and admin events

**Detection.**
- Rule engine with nested conditions (all / any / not), field matching and
  decoded PowerShell command lines
- Behaviour rules: brute force, one account used from many sources, login
  from a new source, success after failures, admin fan-out (lateral movement)
- Attack-story correlation across collectors, for example a guessed login
  followed by activity on the same host
- 600+ rules, including 559 imported Sigma rules
- Alert grouping and suppression per rule and tenant
- MITRE ATT&CK coverage page

**Investigation and response.** Alerts, findings, cases and incidents; analyst
search; threat intelligence feeds (IOC matching); vulnerability management with
the CISA KEV catalog; asset and identity views; a local AI analyst (Ollama, runs
on your own machine so data never leaves the host).

**Operations.** Slack, Teams, webhook and email alert notifications; daily feed
sync; collector health checks; backup and restore drills; privilege-drift checks.

**Security by design.**
- PostgreSQL row-level security on every tenant table (forced RLS), with signed,
  single-use tenant context
- OIDC single sign-on (Keycloak), role-based permissions and an append-only audit log
- Secret scanning (gitleaks) and container security checks in CI

## Architecture

| Layer | Technology |
|---|---|
| API | Python, FastAPI, Pydantic |
| Database | PostgreSQL 16 (SQLite for local development) |
| Console | React, TypeScript, Vite |
| Collectors | Python agents for Linux, Windows and Suricata |
| Identity | Keycloak (OIDC) |
| Streaming (optional) | Redpanda, OpenSearch |
| Tests | pytest (unit, integration, real PostgreSQL), Playwright end-to-end |

```
backend/     API, detection engine, database and migrations
frontend/    analyst console
tools/       collectors, detection tools, operations scripts
tests/       unit, integration and end-to-end tests
docs/        architecture, contracts, operations and testing guides
```

## Quick start

```bash
python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements.txt -r backend/requirements-dev.txt
backend/.venv/bin/python -m backend.database.migrations
backend/.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Console:

```bash
cd frontend && npm ci && npm run dev
```

Tests:

```bash
backend/.venv/bin/python -m pytest -q
```

See `backend/README.md` for configuration, `docs/testing.md` for the test
suites, and `docs/ops/` for deployment guides (SSO, Windows collector,
network sensor, backups, operations).

## Tested against real attacks

The platform was tested in a lab with Ubuntu, Windows 10 and Kali Linux
machines: SSH and SMB password guessing followed by a successful login, and an
antivirus test file on Windows, were detected with the attacker address, user
and host. See
`docs/testing/KALI_ATTACK_TEST_2026-12-16.md`.

## License

MIT, see `LICENSE`. The imported Sigma rules are under the Detection Rule
License 1.1 (SigmaHQ).
