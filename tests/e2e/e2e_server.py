"""Isolated backend for browser end-to-end tests. NEVER use against real data.

Creates a throwaway SQLite database, seeds a tenant with test users, replaces
JWKS retrieval with a locally generated signing key (as tests/conftest.py does)
and serves the real FastAPI app on 127.0.0.1 only. Tokens for the seeded users
are written to a JSON file so the browser test can sign in.

Usage: SENTINEL_E2E=1 python tests/e2e/e2e_server.py --port 8765 --tokens /path/tokens.json
"""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

USERS = {  # user id -> (subject, role)
    "user_admin": ("subject-admin", "role_default_tenant_admin"),
    "user_analyst": ("subject-analyst", "role_default_security_analyst"),
    "user_ro": ("subject-ro", "role_default_read_only"),
}
ISSUER, AUDIENCE = "https://issuer.e2e.test", "sentinel-api"


def seed(database_path):
    from backend.database.migrations import migrate
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    migrate(connection)
    run = connection.execute
    for user_id, (subject, _role) in USERS.items():
        run("INSERT INTO users(id,issuer,subject,email,display_name,status) VALUES(?,?,?,?,?,'active')",
            (user_id, ISSUER, subject, f"{user_id}@e2e.test", user_id))
        run("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default',?,'active')", (user_id,))
    run("INSERT INTO provider_connections(id,tenant_id,name,issuer,jwks_url,audience,status,approved_by,approved_at) "
        "VALUES('pc_e2e','tenant_default','E2E provider',?,?,?,'active','user_admin',CURRENT_TIMESTAMP)",
        (ISSUER, ISSUER + "/jwks", AUDIENCE))
    for user_id, (subject, role) in USERS.items():
        run("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) "
            "VALUES(?, 'tenant_default','pc_e2e',?,?,'verified_flow')", ("ei_" + user_id, subject, user_id))
        run("INSERT INTO membership_roles(tenant_id,user_id,role_id) VALUES('tenant_default',?,?)", (user_id, role))
        run("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) "
            "VALUES(?, 'tenant_default',?,?,'administrator',?,?)", ("grant_" + user_id, user_id, role, "e2e:" + user_id, "user_admin"))
    # A second tenant whose data must never appear for tenant_default users.
    run("INSERT INTO tenants(id,name,status) VALUES('tenant_other','Other tenant','active')")
    run("INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state) VALUES('tenant_other','asset_other','server','other-tenant-secret-host','active')")
    connection.commit()
    connection.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--tokens", required=True)
    args = parser.parse_args()
    if os.environ.get("SENTINEL_E2E") != "1":
        sys.exit("Refusing to start: set SENTINEL_E2E=1 (this server uses test identities).")

    workdir = Path(tempfile.mkdtemp(prefix="sentinel-e2e-"))
    database_path = workdir / "e2e.db"
    os.environ.update({"SENTINEL_DATABASE_BACKEND": "sqlite", "SENTINEL_DATABASE_PATH": str(database_path),
                       "SENTINEL_OIDC_ISSUER": ISSUER, "SENTINEL_OIDC_AUDIENCE": AUDIENCE,
                       "SENTINEL_OIDC_JWKS_URL": ISSUER + "/jwks"})
    os.environ.pop("SENTINEL_BFF_ENABLED", None)
    # AI Analyst: local model (real Ollama by default; tests point E2E_LLM_URL at tests/e2e/fake_llm.py).
    os.environ["SENTINEL_OLLAMA_BASE_URL"] = os.environ.get("E2E_LLM_URL", "http://127.0.0.1:11434/v1")
    os.environ["SENTINEL_AI_MODEL_ROUTES"] = json.dumps([{
        "model_id": "local-analyst", "provider": "ollama",
        "provider_model": os.environ.get("E2E_LLM_MODEL", "qwen2.5:3b"),
        "capabilities": ["security_analysis"], "timeout_seconds": 240, "max_output_tokens": 700}])
    os.environ["SENTINEL_AI_TENANT_MODELS"] = json.dumps({"tenant_default": ["local-analyst"]})

    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from backend.database import connection as db_connection
    from backend.identity import auth

    db_connection.DATABASE_PATH = database_path
    seed(database_path)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk.update({"kid": "e2e-key", "use": "sig", "alg": "RS256"})

    async def fake_fetch_jwks(url):
        return {"keys": [public_jwk]}

    auth._fetch_jwks = fake_fetch_jwks
    now = int(time.time())
    tokens = {user_id: jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": subject, "iat": now, "exp": now + 3600},
                                  private_key, algorithm="RS256", headers={"kid": "e2e-key"})
              for user_id, (subject, _role) in USERS.items()}
    # Register a real collector workload (Ed25519 key) so tests can run tools/collector.
    from backend.events.workloads import issue_workload_key
    key_file = Path(args.tokens).with_name("collector.pem")
    credential = issue_workload_key(tenant_id="tenant_default", source_id="linux-ssh", source_instance_id="e2e-vm",
                                    connector_id="ssh-journal", product="openssh", private_key_file=key_file,
                                    expires_in_days=1)
    fd = os.open(Path(args.tokens).with_name("collector.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"key_id": credential["key_id"], "key_file": str(key_file)}, fh)
    keycloak_key = Path(args.tokens).with_name("collector-keycloak.pem")
    keycloak = issue_workload_key(tenant_id="tenant_default", source_id="keycloak", source_instance_id="e2e-idp",
                                  connector_id="keycloak-events", product="keycloak", private_key_file=keycloak_key,
                                  expires_in_days=1)
    fd = os.open(Path(args.tokens).with_name("collector-keycloak.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"key_id": keycloak["key_id"], "key_file": str(keycloak_key)}, fh)
    auditd_key = Path(args.tokens).with_name("collector-auditd.pem")
    auditd = issue_workload_key(tenant_id="tenant_default", source_id="linux-auditd", source_instance_id="e2e-vm",
                                connector_id="auditd", product="auditd", private_key_file=auditd_key,
                                expires_in_days=1)
    fd = os.open(Path(args.tokens).with_name("collector-auditd.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"key_id": auditd["key_id"], "key_file": str(auditd_key)}, fh)
    windows_key = Path(args.tokens).with_name("collector-windows.pem")
    windows = issue_workload_key(tenant_id="tenant_default", source_id="windows-eventlog", source_instance_id="WIN10-LAB",
                                 connector_id="windows-eventlog", product="windows", private_key_file=windows_key,
                                 expires_in_days=1)
    fd = os.open(Path(args.tokens).with_name("collector-windows.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"key_id": windows["key_id"], "key_file": str(windows_key)}, fh)
    suricata_key = Path(args.tokens).with_name("collector-suricata.pem")
    suricata = issue_workload_key(tenant_id="tenant_default", source_id="network-suricata", source_instance_id="e2e-sensor",
                                  connector_id="suricata-eve", product="suricata", private_key_file=suricata_key,
                                  expires_in_days=1)
    fd = os.open(Path(args.tokens).with_name("collector-suricata.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"key_id": suricata["key_id"], "key_file": str(suricata_key)}, fh)
    fd = os.open(args.tokens, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(tokens, fh)

    import uvicorn
    from backend.main import app
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
