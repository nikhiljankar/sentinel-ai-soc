# SENTINEL AI — Phase 2.2: Identity and Authorization Architecture

**Phase:** 2.2.4 — Identity and Authorization Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers human authentication, OIDC/JWT validation, workload identity, service-to-service authentication, tenant context propagation, RBAC and permissions, MSSP delegated authorization, privileged administration, break-glass access, session management, token lifetime and revocation, signing-key rotation, authorization failure, audit requirements, and identity threat scenarios. Distinguishes implemented controls from proposed controls.

---

## 1. Identity Model Overview

```mermaid
flowchart TB
    subgraph Human[Human Identities]
        User[User] --> IdP[Tenant OIDC IdP]
        IdP --> JWT[JWT Bearer Token]
        JWT --> API[FastAPI / PS-01]
    end

    subgraph Workload[Workload Identities]
        Collector[Collector] --> Ed25519[Ed25519 Key Pair]
        Ed25519 --> SignedReq[Signed HTTP Request]
        SignedReq --> API
    end

    subgraph Platform[Platform Identities]
        Svc[Service] --> SvcCred[Service Credential]
        SvcCred --> SvcAuth[Service-to-Service Auth]
        SvcAuth --> API
    end

    API --> Principal[Principal Resolution]
    Principal --> TenantCtx[Tenant Context]
    Principal --> Perms[Permission Set]
    TenantCtx --> AuthZ[Authorization Checks]
    Perms --> AuthZ
    AuthZ --> Audit[PS-08 Audit]
```

**Key Distinctions:**
- **Human identities:** Authenticated via tenant-configured OIDC providers; JWT validated against tenant-scoped JWKS
- **Workload identities:** Provisioned per-tenant, per-source; Ed25519 signed requests; bound to source instance
- **Platform identities:** Service-to-service (not yet implemented); will require verifiable workload identity per hop
- **Tenant context:** Derived from authenticated principal; never trusted from request body

---

## 2. Human Authentication (Implemented)

### 2.1 OIDC/JWKS Validation Flow

```mermaid
sequenceDiagram
    participant User
    participant Browser
    participant API as FastAPI
    participant IdP as Tenant OIDC IdP
    participant DB as Relational DB

    User->>Browser: Sign in via IdP
    Browser->>IdP: OIDC Authorization Code Flow
    IdP-->>Browser: ID Token + Access Token
    Browser->>API: GET /api/v1/... Authorization: Bearer <access_token>\nX-Tenant-ID: tnt_...
    API->>API: Extract issuer, subject from unverified JWT
    API->>DB: Lookup provider_connection by issuer + tenant_id
    API->>IdP: Fetch JWKS (cached, validated HTTPS, public IP)
    API->>API: Verify RS256 signature, iss, aud, exp, sub
    API->>DB: Resolve external_identity → user → membership → role grants
    API->>API: Build Principal {user_id, tenant_id, issuer, subject, permissions, provider_id, identity_id}
    API-->>Browser: Response
```

### 2.2 Implemented Controls (backend/identity/auth.py)

| Control | Implementation | Evidence |
|---------|----------------|----------|
| **JWT algorithm enforcement** | RS256 only; rejects `alg=none`, HS256, ES256 | `_decode_for_provider`: `header.get("alg") != "RS256"` → reject |
| **JWKS fetching** | HTTPS only; public IP validation; size limits (1MB); chunked encoding handling | `_fetch_jwks`, `_public_addresses`, `_read_chunked` |
| **JWKS caching** | 5-min TTL; max 512 entries; refresh cooldown 5s; LRU eviction | `_jwks_cache`, `_cache_jwks`, `_JWKS_CACHE_SECONDS` |
| **Key validation** | RSA key size ≥ 2048; `use=sig`, `key_ops` includes verify | `_find_key`, `signing_key.key_size` check |
| **Claim validation** | `exp`, `sub`, `iss`, `aud` required; 30s leeway | `jwt.decode` with `options={"require": ["exp", "sub", "iss", "aud"]}, leeway=30` |
| **Provider config validation** | HTTPS issuer/JWKS; no userinfo/password/port/fragment; audience required | `validate_provider_configuration` |
| **Bootstrap subject gating** | New providers start `pending_approval`; only `bootstrap_subject` allowed until approved | Migration v3: `bootstrap_subject` column + trigger |
| **Tenant scoping** | Route `tenant_id` must match `principal.tenant_id` | `scoped_permission` dependency in `main.py`, `events/api.py` |
| **Active status checks** | Tenant, provider, identity, user, membership all must be `active` | `_resolve_principal` lines 441-450 |

### 2.3 Identity Data Model (Migrations v1, v2)

```sql
-- Tenants
tenants(id, name, status, created_at)

-- Users (platform-level, linked to external identities)
users(id, issuer, subject, email, display_name, status, created_at, UNIQUE(issuer, subject))

-- Provider Connections (per-tenant OIDC config)
provider_connections(id, tenant_id, name, issuer, client_id, metadata_url, jwks_url,
    audience, status, config_version, approved_by, approved_at, created_by, created_at,
    updated_at, suspended_at, bootstrap_subject,
    UNIQUE(tenant_id, issuer), UNIQUE(tenant_id, id))

-- External Identities (tenant-scoped link to provider)
external_identities(id, tenant_id, provider_connection_id, subject, user_id,
    email_snapshot, email_verified, created_at, last_authenticated_at,
    linked_by, link_method, status, unlinked_at,
    UNIQUE(tenant_id, provider_connection_id, subject))

-- Tenant Memberships
tenant_memberships(tenant_id, user_id, status, created_at, PK(tenant_id, user_id))

-- Roles (per-tenant)
roles(id, tenant_id, name, UNIQUE(tenant_id, name), UNIQUE(tenant_id, id))

-- Permissions (global catalog)
permissions(code, description)

-- Role Permissions
role_permissions(role_id, permission_code, PK(role_id, permission_code))

-- Membership Role Grants (authorization source)
membership_role_grants(id, tenant_id, user_id, role_id, source_kind, source_key,
    external_identity_id, provider_connection_id, provider_group_id,
    granted_by, granted_at, revoked_at, revoked_by, revoke_reason,
    UNIQUE(tenant_id, user_id, role_id, source_kind, source_key),
    CHECK(source_kind='idp_group' → ext IDs required))

-- Auth Sessions (for browser sessions)
auth_sessions(id, tenant_id, user_id, provider_connection_id, external_identity_id,
    created_at, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at,
    revoked_at, revoke_reason, token_hash, csrf_token_hash, auth_time, amr_json,
    source_ip, user_agent_hash)
```

---

## 3. Workload Authentication (Implemented — Collector HTTP v1)

### 3.1 Contract (docs/contracts/collector-http-v1.md)

| Header | Format | Purpose |
|--------|--------|---------|
| `X-Sentinel-Key-Id` | `wlk_[a-f0-9]{32}` | Key identifier |
| `X-Sentinel-Timestamp` | Unix seconds (10-12 digits) | Request timestamp |
| `X-Sentinel-Nonce` | `[a-f0-9]{32}` | Replay prevention |
| `X-Sentinel-Signature` | `[a-f0-9]{128}` | Ed25519 signature |

**Signing Message:**
```
SENTINEL-EVENT-INGEST-V1\n
<METHOD>\n
<PATH>\n
<TIMESTAMP>\n
<NONCE>\n
<SHA256(BODY)>
```

### 3.2 Implemented Controls (backend/events/service.py:117-149)

| Control | Implementation |
|---------|----------------|
| **Key lookup** | `event_workload_keys` joined with `event_workloads`; tenant-scoped |
| **Signature verification** | Ed25519 via `cryptography.hazmat.primitives.asymmetric.ed25519` |
| **Timestamp validation** | ±300 seconds clock skew (`CLOCK_SKEW_SECONDS`) |
| **Nonce replay prevention** | `event_workload_nonces` table; 10-min TTL; `INSERT OR IGNORE` |
| **Key status check** | `key_status='active'` AND `workload_status='active'` rechecked in transaction |
| **Expiry validation** | `not_before ≤ now < expires_at` |
| **Idempotency** | `(tenant_id, source_id, source_instance_id, idempotency_key, record_kind)` unique |

### 3.3 Workload Data Model (Migration v4)

```sql
event_workloads(tenant_id, workload_id, source_id, source_instance_id,
    source_product, source_product_version, connector_id,
    status, created_at, created_by, revoked_at,
    PK(tenant_id, workload_id), UNIQUE(tenant_id, source_id, source_instance_id))

event_workload_keys(tenant_id, key_id, workload_id, public_key, status,
    not_before, expires_at, created_at, revoked_at,
    PK(tenant_id, key_id), UNIQUE(tenant_id, workload_id, key_id),
    FK(tenant_id, workload_id) REFERENCES event_workloads)

event_workload_nonces(tenant_id, key_id, nonce, expires_at,
    PK(tenant_id, key_id, nonce),
    FK(tenant_id, key_id) REFERENCES event_workload_keys ON DELETE CASCADE)
```

---

## 4. Service-to-Service Authentication (Proposed — Not Implemented)

### 4.1 Requirements (Per Baseline v1.0 §5.3, H-09)

| Requirement | Description |
|-------------|-------------|
| **Verifiable identity** | Each service hop carries cryptographically verifiable workload identity |
| **Tenant context propagation** | Receiving service reauthorizes using tenant/resource context from upstream |
| **No ambient trust** | Broker ACLs, search roles, object policies, KMS roles, operator access are separate enforcement points |
| **Fail closed** | Missing principal, tenant, permission, approval, or audit context → deny |

### 4.2 Proposed Design (Candidate, Requires ADR-003/004)

```mermaid
sequenceDiagram
    participant SvcA as Service A (e.g., Outbox Publisher)
    participant Broker as Kafka
    participant SvcB as Service B (e.g., Detection Consumer)

    SvcA->>SvcA: Build message with tenant_id, correlation_id, causation_id
    SvcA->>SvcA: Sign message with service Ed25519 key (PS-12)
    SvcA->>Broker: Produce to tenant-scoped topic
    Broker->>SvcB: Deliver to consumer group
    SvcB->>SvcB: Verify service signature (PS-12)
    SvcB->>SvcB: Validate tenant_id matches consumer's tenant assignment
    SvcB->>SvcB: Reauthorize: check PS-01 permission for target resource
    SvcB->>SvcB: Process with tenant-scoped DB connection
```

**Key Design Decisions (Pending ADR):**
- Service identity: Ed25519 keys per service, managed by PS-12
- Message format: Envelope with `service_id`, `tenant_id`, `payload`, `signature`, `timestamp`
- Broker ACLs: Per-tenant topics or ACLs on shared topics with tenant_id in message header
- Consumer group: Per-tenant consumer groups; no cross-tenant consumption

---

## 5. Tenant Context Propagation

### 5.1 Current Implementation (Human API)

| Layer | Mechanism |
|-------|-----------|
| **HTTP Route** | `scoped_permission` dependency validates `principal.tenant_id == route tenant_id` |
| **Service Function** | All repository functions accept `tenant_id` as first parameter |
| **Database Query** | All queries include `WHERE tenant_id = ?` predicate |
| **Audit** | `audit_events.tenant_id` populated from principal |

### 5.2 Required for Async Path (Target)

| Component | Propagation Mechanism |
|-----------|----------------------|
| **Outbox Entry** | `tenant_id` column in `event_outbox`; canonical event carries `tenant_id` |
| **Broker Message** | `tenant_id` in message header + payload; consumer validates match |
| **Consumer** | Reads `tenant_id` from message; opens tenant-scoped DB connection; revalidates |
| **Search Index** | Document includes `tenant_id`; query-time filter enforced by PS-05 |
| **Object Evidence** | Object key includes `tenant_id` prefix; IAM policy enforces tenant |
| **Audit** | Every async operation writes to `audit_events` with `tenant_id` |

**Invariant:** No component trusts `tenant_id` from message body alone. Always derived from authenticated context (human principal, workload key, or service identity).

---

## 6. RBAC and Permissions

### 6.1 Permission Catalog (Implemented)

| Permission | Description | Default Roles |
|------------|-------------|---------------|
| `tenant:manage` | Create/update tenant, manage providers | `tenant_admin` |
| `members:read` | List tenant members | `tenant_admin`, `security_analyst`, `read_only` |
| `members:manage` | Add/remove members | `tenant_admin` |
| `roles:manage` | Manage role grants | `tenant_admin` |
| `assets:read` | View assets | `tenant_admin`, `security_analyst`, `asset_manager`, `read_only` |
| `assets:create` | Create assets | `tenant_admin`, `security_analyst`, `asset_manager` |
| `assets:update` | Update assets | `tenant_admin`, `security_analyst`, `asset_manager` |
| `assets:retire` | Retire assets | `tenant_admin`, `asset_manager` |
| `assets:manage_relationships` | Manage asset relationships | `tenant_admin`, `security_analyst`, `asset_manager` |
| `audit:read` | Read audit events | `tenant_admin`, `security_analyst` |
| `events:read` | Query normalized events | `tenant_admin`, `security_analyst` |
| `events:replay` | Replay events | `tenant_admin` |
| `alerts:read` | View alerts | `tenant_admin`, `security_analyst` |
| `alerts:manage` | Acknowledge/resolve alerts | `tenant_admin`, `security_analyst` |
| `findings:read` | View findings | `tenant_admin`, `security_analyst` |
| `findings:manage` | Transition findings | `tenant_admin`, `security_analyst` |

### 6.2 Grant Model (Implemented — Migration v2, v10)

```sql
membership_role_grants(
    id, tenant_id, user_id, role_id,
    source_kind IN ('administrator', 'idp_group', 'migration'),
    source_key,  -- e.g., "admin:grant_123" or "idp_group:group_456"
    external_identity_id, provider_connection_id, provider_group_id,
    granted_by, granted_at, revoked_at, revoked_by, revoke_reason,
    UNIQUE(tenant_id, user_id, role_id, source_kind, source_key)
)
```

**Active grants only:** `revoked_at IS NULL` → permission effective.

### 6.3 Permission Resolution (Implemented — backend/identity/auth.py:459-466)

```sql
SELECT DISTINCT rp.permission_code
FROM membership_role_grants g
JOIN tenant_memberships m ON m.tenant_id=g.tenant_id AND m.user_id=g.user_id AND m.status='active'
JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
JOIN role_permissions rp ON rp.role_id=r.id
WHERE g.tenant_id=? AND g.user_id=? AND g.revoked_at IS NULL
```

---

## 7. MSSP Delegated Authorization (Proposed — Requires PO-03)

### 7.1 Delegation Grant Model (Candidate)

```sql
-- Requires PO-03 approval
delegated_access_grants(
    id, parent_tenant_id, child_tenant_id,
    parent_actor_user_id,  -- who in parent org
    resource_scope,        -- e.g., "events:read,alerts:read,investigations:read"
    resource_filter,       -- optional: specific source_ids, severity, time range
    permissions JSON,      -- explicit permission codes
    approved_by_child_admin_user_id,
    approved_at,
    expires_at,
    revoked_at, revoked_by, revoke_reason,
    status IN ('active', 'revoked', 'expired'),
    UNIQUE(parent_tenant_id, child_tenant_id, parent_actor_user_id)
)
```

### 7.2 Enforcement Rules

| Rule | Enforcement Point |
|------|-------------------|
| Parent never has implicit child access | API layer: no automatic cross-tenant query |
| Delegation requires child admin approval | Delegation grant creation requires `approved_by_child_admin_user_id` |
| Delegation is time-bounded | `expires_at` required; max duration per policy |
| Delegation is resource-scoped | `resource_scope` + `resource_filter` limit accessible data |
| Delegation revocation is immediate | `revoked_at` set → active sessions terminated; audit on both tenants |
| No transitive delegation | Query: `parent_tenant_id` must match requesting principal's tenant |

---

## 8. Privileged Administration and Break-Glass

### 8.1 Privileged Operations Requiring Elevated Authorization

| Operation | Current Control | Proposed Enhancement |
|-----------|-----------------|---------------------|
| Tenant create/suspend/terminate | `tenant:manage` permission | JIT access + approval (OP-07) |
| Provider configuration (activate/suspend) | `tenant:manage` + provider ownership | Config change approval workflow |
| Role/permission catalog changes | `roles:manage` | Separate `platform:manage_roles` (PS-01) |
| Detection content promotion | AD-13 owner permission | AD-13 governance workflow (separate) |
| AI model/provider allowlist | PS-09 admin permission | Evaluation gate + approval |
| Key rotation/revocation | PS-12 admin permission | Dual-control + audit |

### 8.2 Break-Glass Access (Proposed — OP-07)

```mermaid
flowchart TD
    A[Operator requests break-glass] --> B{Valid justification?}
    B -->|No| C[Deny + audit]
    B -->|Yes| D[Create time-limited session\nmax 4 hours]
    D --> E[Scoped to single tenant\nor platform-wide with reason]
    E --> F[All actions audited to PS-08\nwith break-glass flag]
    F --> G[Auto-revoke at expiry\nor manual revoke]
    G --> H[Post-incident review required\nwithin 24 hours]
```

**Implementation Requirements:**
- Separate break-glass role/permission not usable for normal operations
- Every break-glass action recorded in `audit_events` with `reason='break_glass'`
- Requires post-access review by security leadership (XC-03/IPSA)
- Platform-wide break-glass requires two-person authorization

---

## 9. Session Management

### 9.1 Human Sessions (Implemented — Migration v2)

| Property | Value |
|----------|-------|
| **Session ID** | `ses_<uuid>` |
| **Token storage** | `token_hash` (SHA-256 of opaque token); `csrf_token_hash` |
| **Idle timeout** | Configurable (default 30 min); `idle_expires_at` |
| **Absolute timeout** | Configurable (default 12 hours); `absolute_expires_at` |
| **Revocation** | `revoked_at` + `revoke_reason`; immediate effect |
| **AMR tracking** | `amr_json` stores authentication methods references |
| **Multi-tenant sessions** | `auth_session_memberships` links session to multiple tenants |

### 9.2 Workload Sessions

Workloads are **stateless** — each request independently authenticated via Ed25519 signature. No session state maintained.

### 9.3 Service Sessions (Proposed)

Service-to-service calls will use short-lived signed requests (not persistent sessions). Each request carries service identity, timestamp, nonce, and signature.

---

## 10. Token Lifetime and Revocation

| Token Type | Lifetime | Revocation Mechanism |
|------------|----------|---------------------|
| **OIDC Access Token** | Per IdP (typically 1-2 hours) | IdP-side; SENTINEL validates `exp` on each request |
| **OIDC Refresh Token** | Per IdP | IdP-side; not stored by SENTINEL |
| **SENTINEL Session Token** | Idle: 30 min; Absolute: 12 hr | `auth_sessions.revoked_at`; validated on each request |
| **Workload Key** | Configurable `not_before` / `expires_at` | `event_workload_keys.status='revoked'` + `revoked_at`; rechecked in transaction |
| **Service Signing Key** | Rotated per PS-12 policy | Key versioning; old keys rejected after grace period |

**Revocation Propagation:**
- Human: Session revoked → subsequent requests denied (token_hash lookup fails)
- Workload: Key revoked → next ingestion request fails signature/status check (rechecked in TX)
- Service: Key rotated → old key version rejected after grace period

---

## 11. Signing Key Rotation

### 11.1 Workload Keys (Implemented)

| Aspect | Mechanism |
|--------|-----------|
| **Provisioning** | `event_workload_keys` insert with `not_before`, `expires_at`, `public_key` |
| **Rotation** | New key inserted with future `not_before`; old key expires per `expires_at` |
| **Revocation** | `status='revoked'`, `revoked_at` set; rechecked in ingestion transaction |
| **Overlap** | Multiple active keys per workload supported (UNIQUE on `tenant_id, workload_id, key_id`) |

### 11.2 OIDC Provider Keys (External)

| Aspect | Mechanism |
|--------|-----------|
| **Rotation** | IdP rotates JWKS; SENTINEL caches for 5 min; auto-refresh on `kid` miss |
| **Validation** | `config_version` in `provider_connections`; config changes require re-approval |
| **Immutability** | Active provider config immutable (migration v3 trigger) |

### 11.3 Service Keys (Proposed — PS-12)

| Aspect | Mechanism |
|--------|-----------|
| **Rotation** | Automated per schedule; new version published to PS-12 key store |
| **Grace Period** | Old version accepted for configurable window (e.g., 24 hours) |
| **Revocation** | Immediate for compromise; published to revocation list |

---

## 12. Authorization Failure Handling

### 12.1 Failure Modes and Responses

| Failure Point | Condition | Response | Audit |
|---------------|-----------|----------|-------|
| **Missing bearer token** | No `Authorization: Bearer` header | 401 `Bearer authentication required` | `authentication.denied` reason=`missing_bearer` |
| **Invalid JWT signature** | RS256 verification fails | 401 `Invalid bearer token` | `authentication.denied` reason=`invalid_signature` |
| **Expired JWT** | `exp` in past | 401 `Invalid bearer token` | `authentication.denied` reason=`expired_jwt` |
| **Wrong issuer/audience** | `iss`/`aud` mismatch | 401 `Invalid bearer token` | `authentication.denied` reason=`invalid_issuer`/`invalid_audience` |
| **Provider inactive** | `provider_connections.status != 'active'` | 401 `Invalid bearer token` | `authentication.denied` reason=`inactive_provider` |
| **Tenant suspended** | `tenants.status != 'active'` | 401/403 `User is not provisioned` | `authentication.denied` reason=`suspended_tenant` |
| **Identity inactive** | `external_identities.status != 'active'` | 403 `User is not provisioned` | `authentication.denied` reason=`inactive_external_identity` |
| **User disabled** | `users.status != 'active'` | 403 `User is not provisioned` | `authentication.denied` reason=`inactive_user` |
| **Membership revoked** | `tenant_memberships.status != 'active'` | 403 `User is not provisioned` | `authentication.denied` reason=`inactive_membership` |
| **No active grants** | No `membership_role_grants` with `revoked_at IS NULL` | 403 `Insufficient permission` | `authorization.denied` |
| **Permission missing** | Required perm not in principal.permissions | 403 `Insufficient permission` | `authorization.denied` reason=`Missing permission: X` |
| **Tenant scope mismatch** | `principal.tenant_id != route tenant_id` | 404 `Tenant not found` | `authorization.denied` reason=`tenant_scope_mismatch` |
| **Workload key invalid** | Signature/timestamp/nonce/status fail | 401 `Invalid workload credentials` | `event.ingestion.denied` |
| **Nonce replay** | Nonce already in `event_workload_nonces` | 409 `Request replay rejected` | `event.ingestion.denied` reason=`request_nonce_replayed` |
| **Idempotency conflict** | Same key, different content | 409 `Idempotency key conflicts` | `event.ingestion.conflict` |

### 12.2 Fail-Closed Principle

**Every authorization check fails closed:** Missing context, expired credentials, revoked status, or permission gap → explicit deny with audit. No implicit allow.

---

## 13. Audit Requirements (PS-08 / XC-07)

### 13.1 Identity Audit Events (Implemented — `identity_audit_events`)

| Event | Trigger | Fields |
|-------|---------|--------|
| `authentication.accepted` | Successful principal resolution | `provider_id`, `identity_id`, `request_id`, `source_ip` |
| `authentication.denied` | Any auth failure (see §12.1) | `provider_id`, `identity_id` (if known), `reason`, `request_id`, `source_ip` |
| `authorization.denied` | Permission check fails | `actor_type='user'`, `actor_id`, `resource_type='api_route'`, `resource_id=path`, `reason='Missing permission: X'` |
| `provider.created/activated/suspended` | Provider lifecycle | `actor_user_id`, `details_json` |
| `identity.linked/unlinked` | External identity changes | `actor_user_id`, `external_identity_id` |
| `role_grant.granted/revoked` | Grant changes | `actor_user_id`, `grant_id`, `role_id`, `revoke_reason` |

### 13.2 Application Audit Events (Implemented — `audit_events`)

| Event | Trigger | Append-Only Enforcement |
|-------|---------|------------------------|
| `event.ingested` | Event accepted | SQLite trigger `audit_events_no_update/no_delete` |
| `detection.alert.created` | Alert created | Same triggers |
| `alert.acknowledged/resolved` | Alert transition | Same triggers |
| `finding.transitioned` | Finding status change | Migration v9/v10 trigger `finding_status_guard` |
| `event.replayed` | Event replay | Same triggers |
| `asset.created/updated/retired` | Asset lifecycle | Same triggers |

---

## 14. Identity Threat Scenarios and Mitigations

| Threat Scenario | Impact | Mitigation (Implemented/Proposed) |
|-----------------|--------|-----------------------------------|
| **Token theft** | Attacker uses stolen access token | Short token lifetime; session idle/absolute expiry; token_hash not reversible; revocation |
| **JWT algorithm confusion** | `alg=none` or HS256 attack | Enforce RS256 only; reject unknown alg |
| **JWKS poisoning** | Attacker serves malicious keys | HTTPS only; public IP validation; size limits; caching with TTL |
| **Provider impersonation** | Rogue provider added | `pending_approval` state; bootstrap subject gating; admin approval required |
| **Tenant confusion** | Cross-tenant access via tenant_id manipulation | `scoped_permission` enforces `principal.tenant_id == route tenant_id`; 404 on mismatch |
| **Privilege escalation** | User gains unauthorized permissions | Grant-based RBAC; `revoked_at` immediate; audit on every grant/revoke |
| **Workload key compromise** | Attacker signs events as legitimate workload | Short key lifetime; nonce replay prevention; key revocation; per-source binding |
| **Nonce prediction** | Attacker predicts/brute-forces nonce | 32-byte hex (128 bits); 10-min TTL; `INSERT OR IGNORE` atomic |
| **Idempotency collision** | Attacker reuses key with different payload | Content SHA-256 stored; conflict detected and rejected |
| **Session fixation** | Attacker forces known session ID | Server-generated `ses_<uuid>`; token_hash random |
| **CSRF** | Cross-site request forgery on browser | `csrf_token_hash` in session; double-submit cookie pattern (frontend integration needed) |
| **Break-glass abuse** | Operator uses elevated access inappropriately | Time-limited; scoped; fully audited; post-review required |
| **Service identity spoofing** | Compromised service impersonates another | Per-service Ed25519 keys; message signing; PS-12 key management |

---

## 15. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| OIDC/JWKS JWT validation | **IMPLEMENTED AND VERIFIED** | `backend/identity/auth.py:230-421`, `test_identity_alert_lifecycle.py` |
| Tenant-scoped principal | **IMPLEMENTED AND VERIFIED** | `Principal` dataclass, `get_principal` |
| RBAC permission enforcement | **IMPLEMENTED AND VERIFIED** | `require_permission`, `scoped_permission`, `test_api_security.py` |
| Workload Ed25519 auth | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:117-149`, `test_collector_http_contract.py` |
| Nonce replay prevention | **IMPLEMENTED AND VERIFIED** | `event_workload_nonces`, `test_event_ingestion.py` |
| Idempotency | **IMPLEMENTED AND VERIFIED** | `security_events` unique constraint, `test_event_ingestion.py` |
| Provider bootstrap gating | **IMPLEMENTED AND VERIFIED** | Migration v3, `bootstrap_subject`, `test_provider_setup.py` |
| Audit append-only | **IMPLEMENTED AND VERIFIED** | SQLite triggers, migration v1/v2/v5/v6/v7/v8/v9/v10 |
| Session management | **IMPLEMENTED AND VERIFIED** | `auth_sessions`, `auth_session_memberships`, `test_identity_remediation.py` |
| Service-to-service auth | **PROPOSED** | Design only; requires ADR-003/004 |
| MSSP delegated authorization | **PROPOSED** | Requires PO-03; design documented |
| Break-glass access | **PROPOSED** | Requires OP-07; design documented |
| Per-tenant key hierarchy (KMS) | **PARTIALLY IMPLEMENTED** | Ed25519 workload keys; general KMS **NOT ESTABLISHED** |
| Cross-plane tenant isolation (broker/search/object) | **ARCHITECTURE REQUIREMENT** | Baseline v1.0 H-06; not verified |

---

## 16. Open Decisions Blocking Identity/Authorization

| Decision | Impact | Status |
|----------|--------|--------|
| PO-03: MSSP parent/child & delegation | Delegated access model, cross-tenant queries | **OPEN** |
| PO-08: AI autonomy/data policy | AI gateway data egress scope, model allowlist | **OPEN** |
| ADR-003: Service identity & auth | Service-to-service auth mechanism | **OPEN** |
| ADR-004: Canonical external schema mapping | Workload identity in event contracts | **OPEN** |
| ADR-009: Broker/stream semantics | Async consumer identity propagation | **OPEN** |
| ADR-012: Key lifecycle & recovery | PS-12 KMS design, rotation, compromise response | **OPEN** |
| OP-07: Support/privileged access | Break-glass, JIT, operator session design | **OPEN** |

---

## 17. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5.3, §8, H-09
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §5.3, §8
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-03, PO-08, PO-15
- [Collector HTTP v1 Contract](../../contracts/collector-http-v1.md)
- [Cryptographic Security Policy](../cryptographic-security-policy.md)
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md) — ADR-003, ADR-004, ADR-009, ADR-012
- Backend implementation: `backend/identity/auth.py`, `backend/events/service.py`, `backend/events/workloads.py`, `backend/database/migrations.py` (v1-v10)
- Tests: `tests/test_identity_alert_lifecycle.py`, `tests/test_collector_http_contract.py`, `tests/test_event_ingestion.py`, `tests/test_api_security.py`, `tests/test_identity_remediation.py`, `tests/test_provider_setup.py`