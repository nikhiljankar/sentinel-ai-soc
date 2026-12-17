import asyncio
import sqlite3
import time
import jwt
import pytest

UNIT_MODULES = {
    "test_ai_gateway",
    "test_canonical_events",
    "test_dataset_manifest",
    "test_event_boundaries",
    "test_infrastructure_adapters",
    "test_provider_setup",
    "test_tenant_context",
}
REAL_INFRA_MODULES = {"test_real_infrastructure", "test_postgres_infrastructure", "test_postgres_rls"}


def pytest_collection_modifyitems(items):
    """Give every current suite a stable unit/integration/real-infra category."""
    for item in items:
        module = item.path.stem
        if module in REAL_INFRA_MODULES:
            item.add_marker(pytest.mark.real_infrastructure)
        elif module in UNIT_MODULES:
            item.add_marker(pytest.mark.unit)
        else:
            item.add_marker(pytest.mark.integration)
import httpx
from cryptography.hazmat.primitives.asymmetric import rsa

from backend.database import connection as db_connection
from backend.database.migrations import migrate
from backend.identity import auth
from backend.main import app


class APIClient:
    """Synchronous test wrapper over httpx ASGI transport (no lifespan thread portal)."""
    def __init__(self, application):
        self.transport = httpx.ASGITransport(app=application)

    async def _request(self, method, url, **kwargs):
        async with httpx.AsyncClient(transport=self.transport, base_url="http://test") as client:
            return await client.request(method, url, **kwargs)

    def request(self, method, url, **kwargs):
        return asyncio.run(self._request(method, url, **kwargs))

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def patch(self, url, **kwargs):
        return self.request("PATCH", url, **kwargs)


@pytest.fixture
def api_env(tmp_path, monkeypatch):
    database_path = tmp_path / "api-test.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    migrate(connection)
    connection.execute("INSERT INTO tenants(id,name,status) VALUES('tenant_b','Tenant B','active')")
    connection.execute("INSERT INTO roles(id,tenant_id,name) VALUES('role_b_admin','tenant_b','tenant_admin')")
    connection.execute("INSERT INTO role_permissions(role_id,permission_code) SELECT 'role_b_admin',permission_code FROM role_permissions WHERE role_id='role_default_tenant_admin'")
    connection.execute("INSERT INTO users(id,issuer,subject,email,display_name,status) VALUES('user_a','https://issuer.test','subject-a','a@test','User A','active')")
    connection.execute("INSERT INTO users(id,issuer,subject,email,display_name,status) VALUES('user_b','https://issuer.test','subject-b','b@test','User B','active')")
    connection.execute("INSERT INTO users(id,issuer,subject,email,display_name,status) VALUES('user_ro','https://issuer.test','subject-ro','ro@test','Read Only','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','user_a','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_b','user_b','active')")
    connection.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','user_ro','active')")
    connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,jwks_url,audience,status,approved_by,approved_at) VALUES('pc_default','tenant_default','Test provider','https://issuer.test','https://issuer.test/jwks','sentinel-api','active','user_a',CURRENT_TIMESTAMP)")
    connection.execute("INSERT INTO provider_connections(id,tenant_id,name,issuer,jwks_url,audience,status,approved_by,approved_at) VALUES('pc_b','tenant_b','Test provider','https://issuer.test','https://issuer.test/jwks','sentinel-api','active','user_b',CURRENT_TIMESTAMP)")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_a','tenant_default','pc_default','subject-a','user_a','verified_flow')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_b','tenant_b','pc_b','subject-b','user_b','verified_flow')")
    connection.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) VALUES('ei_ro','tenant_default','pc_default','subject-ro','user_ro','verified_flow')")
    connection.execute("INSERT INTO membership_roles(tenant_id,user_id,role_id) VALUES('tenant_default','user_a','role_default_tenant_admin')")
    connection.execute("INSERT INTO membership_roles(tenant_id,user_id,role_id) VALUES('tenant_b','user_b','role_b_admin')")
    connection.execute("INSERT INTO membership_roles(tenant_id,user_id,role_id) VALUES('tenant_default','user_ro','role_default_read_only')")
    connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES('grant_a','tenant_default','user_a','role_default_tenant_admin','administrator','test:a','user_a')")
    connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES('grant_b','tenant_b','user_b','role_b_admin','administrator','test:b','user_b')")
    connection.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) VALUES('grant_ro','tenant_default','user_ro','role_default_read_only','administrator','test:ro','user_a')")
    connection.execute("INSERT INTO assets(tenant_id,id,asset_type,name,lifecycle_state) VALUES('tenant_b','asset_b','server','tenant-b-host','active')")
    connection.execute("INSERT INTO audit_events(tenant_id,id,actor_type,action,resource_type,outcome) VALUES('tenant_b','audit_b','system','test','asset','success')")
    connection.commit()
    connection.close()

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    public_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})

    async def fake_fetch_jwks(url):
        return {"keys": [public_jwk]}

    monkeypatch.setattr(auth, "_fetch_jwks", fake_fetch_jwks)
    monkeypatch.setattr(auth, "_jwks_cache", {})
    monkeypatch.setattr(auth, "_jwks_refresh_after", {})
    monkeypatch.setenv("SENTINEL_OIDC_JWKS_URL", "https://issuer.test/.well-known/jwks.json")
    monkeypatch.setenv("SENTINEL_OIDC_ISSUER", "https://issuer.test")
    monkeypatch.setenv("SENTINEL_OIDC_AUDIENCE", "sentinel-api")

    def token(subject, **overrides):
        claims = {
            "iss": "https://issuer.test", "aud": "sentinel-api", "sub": subject,
            "iat": int(time.time()), "exp": int(time.time()) + 300,
        }
        claims.update(overrides)
        return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-key"})

    token.signing_key = private_key

    yield APIClient(app), token, database_path
