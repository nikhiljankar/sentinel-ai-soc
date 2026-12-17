import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
import time
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.database.connection import (
    get_connection,
    set_current_tenant,
    set_current_tenant_assertion,
)
from backend.database.tenant_context import create_tenant_context_assertion
from backend.security.transport import identity_tls_context, deployment_transport

_bearer = HTTPBearer(auto_error=False)
_jwks_cache = {}
_jwks_refresh_after = {}
_jwks_lock = asyncio.Lock()
_JWKS_MAX_BYTES = 1024 * 1024
_JWKS_CACHE_SECONDS = 300
_JWKS_REFRESH_COOLDOWN = 5
_JWKS_MAX_CACHE_ENTRIES = 512
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str
    issuer: str
    subject: str
    permissions: frozenset[str]
    provider_connection_id: str
    external_identity_id: str


def validate_provider_configuration(issuer, jwks_url, audience):
    """Validate required stored configuration before provider activation/use."""
    if not isinstance(issuer, str) or not issuer.strip():
        raise ValueError("Provider issuer is required")
    issuer_parts = urlsplit(issuer)
    if (issuer_parts.scheme.lower() != "https" or not issuer_parts.hostname
            or issuer_parts.username is not None or issuer_parts.password is not None
            or issuer_parts.fragment or issuer_parts.query or issuer_parts.port not in (None, 443)):
        raise ValueError("Provider issuer must be a valid HTTPS issuer")
    if (not isinstance(audience, str) or not audience.strip() or len(audience) > 500
            or any(ord(c) < 32 for c in audience)):
        raise ValueError("Provider audience is required")
    if not isinstance(jwks_url, str) or len(jwks_url) > 2048:
        raise ValueError("Provider JWKS URL is invalid")
    parsed = urlsplit(jwks_url)
    if (parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or parsed.port not in (None, 443)
            or any(ord(c) < 32 or c.isspace() for c in jwks_url)):
        raise ValueError("Provider JWKS URL must be a safe HTTPS endpoint")
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    return host



_LOCAL_DEV_JWKS = (
    "https://sentinel-idp.test/realms/sentinel-dev/"
    "protocol/openid-connect/certs"
)


def _local_dev_jwks(url):
    if url != _LOCAL_DEV_JWKS:
        return False

    if os.environ.get("SENTINEL_LOCAL_IDP_ENABLED") != "1":
        return False

    if deployment_transport(os.environ):
        raise ValueError(
            "Local identity exception forbidden in deployment"
        )

    environment = os.environ.get(
        "SENTINEL_ENV", "development"
    ).strip().lower()

    if environment not in {
        "dev", "development", "test", "testing"
    }:
        raise ValueError("Local identity requires development")

    if not os.environ.get("SENTINEL_LOCAL_IDP_TLS_CA"):
        raise ValueError("Dedicated identity CA required")

    return True


async def _public_addresses(host):
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        records = await asyncio.wait_for(
            asyncio.to_thread(socket.getaddrinfo, host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM),
            timeout=3.0,
        )
        addresses = list(dict.fromkeys(record[4][0] for record in records))
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise ValueError("Provider JWKS host resolves to a non-public address")
    return addresses


async def _read_limited(reader, count):
    if count < 0 or count > _JWKS_MAX_BYTES:
        raise ValueError("JWKS response exceeds size limit")
    value = await asyncio.wait_for(reader.readexactly(count), timeout=5.0)
    return value


async def _read_chunked(reader):
    chunks = []
    total = 0
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=5.0)
        if len(line) > 128 or not line.endswith(b"\r\n"):
            raise ValueError("Invalid JWKS chunk framing")
        size = int(line.split(b";", 1)[0].strip(), 16)
        if size == 0:
            while True:
                trailer = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if trailer in (b"\r\n", b""):
                    break
                if len(trailer) > 8192:
                    raise ValueError("Invalid JWKS trailer")
            break
        total += size
        if total > _JWKS_MAX_BYTES:
            raise ValueError("JWKS response exceeds size limit")
        chunks.append(await _read_limited(reader, size))
        if await _read_limited(reader, 2) != b"\r\n":
            raise ValueError("Invalid JWKS chunk framing")
    return b"".join(chunks)


async def _fetch_from_address(url, host, address):
    parsed = urlsplit(url)
    if _local_dev_jwks(url):
        if host != "sentinel-idp.test" or address != "127.0.0.1":
            raise ValueError("Local identity endpoint mismatch")

        context = identity_tls_context({
            **os.environ,
            "SENTINEL_IDP_TLS_CA":
                os.environ["SENTINEL_LOCAL_IDP_TLS_CA"],
        })
    else:
        context = identity_tls_context()
    reader = writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, 443, ssl=context, server_hostname=host,
                                    ssl_handshake_timeout=5.0), timeout=7.0,
        )
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        host_header = f"[{host}]" if ":" in host else host
        request = (f"GET {target} HTTP/1.1\r\nHost: {host_header}\r\n"
                   "Accept: application/json\r\nAccept-Encoding: identity\r\n"
                   "Connection: close\r\nUser-Agent: sentinel-identity/1\r\n\r\n")
        writer.write(request.encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=5.0)
        status_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
        if len(status_line) > 8192 or not status_line.endswith(b"\r\n"):
            raise ValueError("Invalid JWKS response")
        parts = status_line.decode("ascii", "strict").split()
        if len(parts) != 3 or not parts[0].startswith("HTTP/") or parts[1] != "200":
            raise ValueError("JWKS endpoint returned a non-success response")
        headers = {}
        total_headers = 0
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            total_headers += len(line)
            if total_headers > 32768 or not line.endswith(b"\r\n"):
                raise ValueError("Invalid JWKS response headers")
            if line == b"\r\n":
                break
            if line[:1] in (b" ", b"\t") or b":" not in line:
                raise ValueError("Invalid JWKS response headers")
            name, value = line.split(b":", 1)
            normalized_name = name.decode("ascii", "strict").lower()
            if normalized_name in headers:
                raise ValueError("Ambiguous JWKS response headers")
            headers[normalized_name] = value.strip().decode("ascii", "strict")
        if headers.get("content-encoding", "identity").lower() not in ("", "identity"):
            raise ValueError("Compressed JWKS responses are not accepted")
        transfer = headers.get("transfer-encoding", "").lower()
        if transfer and "content-length" in headers:
            raise ValueError("Ambiguous JWKS response framing")
        if transfer:
            if transfer != "chunked":
                raise ValueError("Unsupported JWKS transfer encoding")
            body = await _read_chunked(reader)
        elif "content-length" in headers:
            body = await _read_limited(reader, int(headers["content-length"]))
        else:
            body_parts = []
            total = 0
            while True:
                part = await asyncio.wait_for(reader.read(min(65536, _JWKS_MAX_BYTES + 1 - total)), timeout=5.0)
                if not part:
                    break
                total += len(part)
                if total > _JWKS_MAX_BYTES:
                    raise ValueError("JWKS response exceeds size limit")
                body_parts.append(part)
            body = b"".join(body_parts)
        return json.loads(body)
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def _fetch_jwks(url):
    host = validate_provider_configuration("https://placeholder.invalid", url, "placeholder")
    addresses = (
        ["127.0.0.1"]
        if _local_dev_jwks(url)
        else await _public_addresses(host)
    )
    last_error = None
    async def fetch_from_resolved_addresses():
        nonlocal last_error
        for address in addresses[:4]:
            try:
                document = await _fetch_from_address(url, host, address)
                if (not isinstance(document, dict) or not isinstance(document.get("keys"), list)
                        or not 1 <= len(document["keys"]) <= 128):
                    raise ValueError("Invalid JWKS document")
                if not any(item.get("kty") == "RSA" and item.get("use", "sig") == "sig"
                           and item.get("alg", "RS256") == "RS256" and isinstance(item.get("kid"), str)
                           and ("key_ops" not in item or "verify" in item.get("key_ops", []))
                           for item in document["keys"] if isinstance(item, dict)):
                    raise ValueError("JWKS has no usable RS256 signing keys")
                return document
            except Exception as exc:
                last_error = exc
        raise ValueError("Unable to retrieve configured JWKS") from last_error
    try:
        return await asyncio.wait_for(fetch_from_resolved_addresses(), timeout=10.0)
    except Exception as exc:
        raise ValueError("Unable to retrieve configured JWKS") from exc


def _cache_jwks(key, document):
    now = time.monotonic()
    expired = [item for item, (expiry, _) in _jwks_cache.items() if expiry <= now]
    for item in expired:
        _jwks_cache.pop(item, None)
        _jwks_refresh_after.pop(item, None)
    if len(_jwks_cache) >= _JWKS_MAX_CACHE_ENTRIES and key not in _jwks_cache:
        oldest = min(_jwks_cache, key=lambda item: _jwks_cache[item][0])
        _jwks_cache.pop(oldest, None)
        _jwks_refresh_after.pop(oldest, None)
    _jwks_cache[key] = (now + _JWKS_CACHE_SECONDS, document)


def _find_key(document, kid):
    return next((item for item in document["keys"]
                 if item.get("kid") == kid and item.get("use", "sig") == "sig"
                 and item.get("kty") == "RSA" and item.get("alg", "RS256") == "RS256"
                 and ("key_ops" not in item or "verify" in item.get("key_ops", []))), None)


async def _decode_for_provider(token, provider):
    cache_key = (provider["id"], provider["config_version"], provider["jwks_url"])
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise jwt.InvalidTokenError("Unsupported token header")
        cached = _jwks_cache.get(cache_key)
        if cached is None or cached[0] <= time.monotonic():
            async with _jwks_lock:
                cached = _jwks_cache.get(cache_key)
                if cached is None or cached[0] <= time.monotonic():
                    _cache_jwks(cache_key, await _fetch_jwks(provider["jwks_url"]))
                    cached = _jwks_cache[cache_key]
        jwk = _find_key(cached[1], header["kid"])
        if jwk is None:
            now = time.monotonic()
            if now >= _jwks_refresh_after.get(cache_key, 0):
                async with _jwks_lock:
                    now = time.monotonic()
                    if now >= _jwks_refresh_after.get(cache_key, 0):
                        _jwks_refresh_after[cache_key] = now + _JWKS_REFRESH_COOLDOWN
                        _cache_jwks(cache_key, await _fetch_jwks(provider["jwks_url"]))
                jwk = _find_key(_jwks_cache[cache_key][1], header["kid"])
        if jwk is None:
            raise jwt.InvalidTokenError("Signing key not found")
        signing_key = jwt.PyJWK.from_dict(jwk, algorithm="RS256").key
        if getattr(signing_key, "key_size", 0) < 2048:
            raise jwt.InvalidTokenError("Signing key is too small")
        claims = jwt.decode(
            token, signing_key, algorithms=["RS256"], issuer=provider["issuer"],
            audience=provider["audience"], options={"require": ["exp", "sub", "iss", "aud"]},
            leeway=30,
        )
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise jwt.InvalidTokenError("Invalid subject")
        return claims
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid bearer token") from exc


def _untrusted_claims(token):
    if not isinstance(token, str) or len(token) > 16384:
        raise HTTPException(status_code=401, detail="Invalid bearer token")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise ValueError
        claims = jwt.decode(token, options={"verify_signature": False, "verify_exp": False,
                                            "verify_aud": False, "verify_iss": False})
        issuer, subject = claims.get("iss"), claims.get("sub")
        if not isinstance(issuer, str) or not issuer or not isinstance(subject, str) or not subject:
            raise ValueError
        return issuer, subject
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid bearer token") from exc


def _audit_auth(connection, tenant_id, action, outcome, *, provider_id=None, identity_id=None,
                request_id=None, source_ip=None, reason=None):
    details = json.dumps({"category": reason}, separators=(",", ":")) if reason else None
    connection.execute(
        """INSERT INTO identity_audit_events(id,tenant_id,provider_connection_id,external_identity_id,
           action,outcome,request_id,source_ip,details_json) VALUES(?,?,?,?,?,?,?,?,?)""",
        ("iae_" + uuid.uuid4().hex, tenant_id, provider_id, identity_id, action, outcome,
         request_id, source_ip, details),
    )


def _audit_early_auth_failure(request, reason):
    """Record safe pre-token failures when the request identifies a real tenant."""
    tenant_id = request.headers.get("X-Tenant-ID")
    request_id = request.headers.get("X-Request-ID")
    source_ip = request.client.host if request.client else None
    if tenant_id:
        connection = get_connection()
        try:
            exists = connection.execute("SELECT 1 FROM tenants WHERE id=?", (tenant_id,)).fetchone()
            if exists:
                _audit_auth(connection, tenant_id, "authentication.denied", "denied",
                            request_id=request_id, source_ip=source_ip, reason=reason)
                connection.commit()
                return
        except Exception:
            connection.rollback()
        finally:
            connection.close()
    # No valid tenant context is available for the tenant-scoped audit table.
    # Keep only the category and correlation identifier; never log headers.
    logger.warning("Authentication denied (category=%s request_id=%s)", reason,
                   request_id if isinstance(request_id, str) and len(request_id) <= 200 else None)


async def get_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    tenant_header: str | None = Header(default=None, alias="X-Tenant-ID"),
) -> Principal:
    requested_tenant = tenant_header or request.headers.get("X-Tenant-ID")
    if requested_tenant is not None:
        if (not isinstance(requested_tenant, str) or len(requested_tenant) > 200
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", requested_tenant) is None):
            _audit_early_auth_failure(request, "malformed_tenant_id")
            raise HTTPException(status_code=400, detail="Invalid X-Tenant-ID")
    set_current_tenant(None)

    settings = getattr(request.app.state, 'browser_auth_settings', None)
    if (credentials is None and request.headers.get('Authorization') is None
            and settings is not None):
        from backend.identity import browser_sessions
        if request.cookies.get(browser_sessions.COOKIE):
            session = await browser_sessions.require(request, settings.origin)
            if requested_tenant is not None and requested_tenant != session.tenant_id:
                raise HTTPException(status_code=403, detail='Browser request rejected')
            requested_tenant = session.tenant_id
            credentials = HTTPAuthorizationCredentials(scheme='Bearer', credentials=session.access_token)

    if credentials is None or credentials.scheme.lower() != "bearer":
        authorization = request.headers.get("Authorization")
        if authorization is None:
            reason = "missing_bearer"
        elif not authorization.strip() or " " not in authorization.strip():
            reason = "malformed_authorization_header"
        else:
            reason = "unsupported_authentication_scheme"
        _audit_early_auth_failure(request, reason)
        raise HTTPException(status_code=401, detail="Bearer authentication required", headers={"WWW-Authenticate": "Bearer"})
    token = credentials.credentials
    try:
        issuer, subject = _untrusted_claims(token)
    except HTTPException:
        _audit_early_auth_failure(request, "malformed_jwt")
        raise
    request_id = request.headers.get("X-Request-ID")
    source_ip = request.client.host if request.client else None

    connection = get_connection()
    try:
        if getattr(connection, "dialect", None) == "postgresql":
            rows = connection.execute(
                "SELECT * FROM sentinel_lookup_provider(?,?,?)",
                (issuer, requested_tenant, subject),
            ).fetchall()
        else:
            query = """SELECT p.id,p.tenant_id,p.issuer,p.jwks_url,p.audience,p.config_version,p.bootstrap_subject
                       FROM provider_connections p JOIN tenants t ON t.id=p.tenant_id
                       WHERE p.issuer=? AND p.status='active' AND t.status='active'
                         AND (p.bootstrap_subject IS NULL OR p.bootstrap_subject=?)"""
            params = [issuer, subject]
            if requested_tenant is not None:
                query += " AND p.tenant_id=?"
                params.append(requested_tenant)
            rows = connection.execute(query, params).fetchall()
        if len(rows) != 1:
            if getattr(connection, "dialect", None) == "postgresql":
                tenant_row, candidate = None, None
                denial_category = "provider_not_available"
            elif requested_tenant:
                tenant_row = connection.execute(
                    "SELECT status FROM tenants WHERE id=?", (requested_tenant,)
                ).fetchone()
                candidate = connection.execute(
                    "SELECT id,status,bootstrap_subject FROM provider_connections WHERE tenant_id=? AND issuer=?",
                    (requested_tenant, issuer),
                ).fetchone() if tenant_row else None
                if tenant_row and tenant_row["status"] != "active":
                    denial_category = "suspended_tenant"
                elif candidate is None:
                    denial_category = "invalid_issuer"
                elif candidate["status"] != "active":
                    denial_category = "inactive_provider"
                elif candidate["bootstrap_subject"] not in (None, subject):
                    denial_category = "provider_scope_mismatch"
                else:
                    denial_category = "provider_not_available"
            else:
                tenant_row, candidate = None, None
                denial_category = "provider_not_available"
            if tenant_row:
                _audit_auth(connection, requested_tenant, "authentication.denied", "denied",
                            provider_id=candidate["id"] if candidate else None,
                            request_id=request_id, source_ip=source_ip, reason=denial_category)
                connection.commit()
            if requested_tenant is None and len(rows) > 1:
                raise HTTPException(status_code=400, detail="X-Tenant-ID is required")
            raise HTTPException(status_code=401, detail="Invalid bearer token")
        provider = rows[0]
        try:
            validate_provider_configuration(provider["issuer"], provider["jwks_url"], provider["audience"])
        except ValueError as exc:
            _audit_auth(connection, provider["tenant_id"], "authentication.denied", "denied",
                        provider_id=provider["id"], request_id=request_id, source_ip=source_ip,
                        reason="provider_configuration_invalid")
            connection.commit()
            raise HTTPException(status_code=401, detail="Invalid bearer token") from exc
    finally:
        connection.close()

    try:
        claims = await _decode_for_provider(token, provider)
    except HTTPException as exc:
        connection = get_connection()
        try:
            cause = getattr(exc, "__cause__", None)
            cause_name = type(cause).__name__ if cause is not None else ""
            category = {
                "ExpiredSignatureError": "expired_jwt",
                "InvalidIssuerError": "invalid_issuer",
                "InvalidAudienceError": "invalid_audience",
                "InvalidSignatureError": "invalid_signature",
            }.get(cause_name, "unknown_key_id" if cause is not None and "Signing key not found" in str(cause)
                  else "token_validation_failed")
            _audit_auth(connection, provider["tenant_id"], "authentication.denied", "denied",
                        provider_id=provider["id"], request_id=request_id, source_ip=source_ip,
                        reason=category)
            connection.commit()
        finally:
            connection.close()
        raise
    return _resolve_principal(request, provider, claims, request_id, source_ip)


def _resolve_principal(request, provider, claims, request_id, source_ip):
    connection = get_connection()
    tenant_id, issuer, subject = provider["tenant_id"], provider["issuer"], claims["sub"]
    try:
        if getattr(connection, "dialect", None) == "postgresql":
            row = connection.execute(
                "SELECT * FROM sentinel_resolve_principal(?,?,?,?,?)",
                (provider["id"], tenant_id, issuer, provider["config_version"], subject),
            ).fetchone()
        else:
            row = connection.execute(
                """SELECT p.id provider_id,p.config_version,e.id identity_id,u.id user_id,
                          u.status user_status,e.status identity_status,m.status membership_status,t.status tenant_status
                   FROM provider_connections p
                   JOIN external_identities e ON e.tenant_id=p.tenant_id AND e.provider_connection_id=p.id
                   JOIN users u ON u.id=e.user_id
                   JOIN tenant_memberships m ON m.tenant_id=e.tenant_id AND m.user_id=e.user_id
                   JOIN tenants t ON t.id=m.tenant_id
                   WHERE p.id=? AND p.tenant_id=? AND p.issuer=? AND p.status='active'
                     AND p.config_version=? AND (p.bootstrap_subject IS NULL OR p.bootstrap_subject=?)
                     AND e.subject=?""",
                (provider["id"], tenant_id, issuer, provider["config_version"], subject, subject),
            ).fetchone()
        if row is None:
            denial_reason = "external_identity_not_found"
        elif row["tenant_status"] != "active":
            denial_reason = "suspended_tenant"
        elif row["identity_status"] != "active":
            denial_reason = "inactive_external_identity"
        elif row["user_status"] != "active":
            denial_reason = "inactive_user"
        elif row["membership_status"] != "active":
            denial_reason = "inactive_membership"
        else:
            denial_reason = None
        if denial_reason is not None:
            if getattr(connection, "dialect", None) != "postgresql":
                _audit_auth(connection, tenant_id, "authentication.denied", "denied",
                            provider_id=provider["id"], identity_id=row["identity_id"] if row else None,
                            request_id=request_id, source_ip=source_ip, reason=denial_reason)
                connection.commit()
            raise HTTPException(status_code=403, detail="User is not provisioned")
        if getattr(connection, "dialect", None) == "postgresql":
            permissions = connection.execute(
                "SELECT * FROM sentinel_lookup_permissions(?,?)",
                (tenant_id, row["user_id"]),
            ).fetchall()
            set_current_tenant_assertion(create_tenant_context_assertion(
                row["user_id"], tenant_id
            ))
        else:
            permissions = connection.execute(
                """SELECT DISTINCT rp.permission_code FROM membership_role_grants g
                   JOIN tenant_memberships m ON m.tenant_id=g.tenant_id AND m.user_id=g.user_id AND m.status='active'
                   JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                   JOIN role_permissions rp ON rp.role_id=r.id
                   WHERE g.tenant_id=? AND g.user_id=? AND g.revoked_at IS NULL""",
                (tenant_id, row["user_id"]),
            ).fetchall()
        _audit_auth(connection, tenant_id, "authentication.accepted", "success",
                    provider_id=provider["id"], identity_id=row["identity_id"],
                    request_id=request_id, source_ip=source_ip)
        connection.execute("UPDATE external_identities SET last_authenticated_at=CURRENT_TIMESTAMP WHERE id=?",
                           (row["identity_id"],))
        connection.commit()
        principal = Principal(row["user_id"], tenant_id, issuer, subject,
                              frozenset(item["permission_code"] for item in permissions),
                              provider["id"], row["identity_id"])
        request.state.principal = principal
        if getattr(connection, "dialect", None) == "postgresql":
            set_current_tenant_assertion(create_tenant_context_assertion(
                principal.user_id, principal.tenant_id
            ))
        else:
            set_current_tenant(tenant_id)
        return principal
    finally:
        connection.close()


def require_permission(permission):
    async def dependency(request: Request, principal: Principal = Depends(get_principal)):
        if permission not in principal.permissions:
            connection = get_connection()
            try:
                connection.execute(
                    """INSERT INTO audit_events(tenant_id,id,actor_type,actor_id,action,resource_type,
                       resource_id,request_id,source_ip,outcome,reason)
                       VALUES(?,lower(hex(randomblob(16))),'user',?,'authorization.denied','api_route', ?, ?,?,'denied',?)""",
                    (principal.tenant_id, principal.user_id, request.url.path,
                     request.headers.get("X-Request-ID"), request.client.host if request.client else None,
                     f"Missing permission: {permission}"),
                )
                connection.commit()
            finally:
                connection.close()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permission")
        return principal
    return dependency
