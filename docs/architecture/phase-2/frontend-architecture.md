# SENTINEL AI — Phase 2.2: Frontend Architecture

**Phase:** 2.2.9 — Frontend Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers React/TypeScript application structure, current demonstration frontend status, authentication, session handling, tenant context, role-based navigation, SOC dashboards, alerts, investigations, cases, asset inventory, evidence viewing, AI findings, approval workflows, API integration, state management, error handling, accessibility, frontend security, and sensitive data handling. Does not describe sample data as live production data.

---

## 1. Current Frontend Status

### 1.1 Implementation Reality

| Aspect | Current State | Production Gap |
|--------|---------------|----------------|
| **Framework** | React 19, TypeScript, Vite | ✅ Modern stack |
| **Backend Integration** | **None** — uses `sampleData.ts` | ❌ No API calls, no auth flow |
| **Authentication** | **None** — no login, no token storage | ❌ OIDC flow not implemented |
| **Tenant Context** | **None** — single static view | ❌ No tenant switching |
| **Authorization** | **None** — all pages accessible | ❌ No RBAC enforcement |
| **Data** | `frontend/src/data/sampleData.ts` | ❌ Sample data only |
| **Routing** | Client-side (React state) | ❌ No protected routes |
| **State Management** | React `useState` only | ❌ No global store, caching, sync |
| **Error Handling** | **None** | ❌ No API error boundaries |
| **Accessibility** | Basic semantic HTML | ❌ Not audited (WCAG 2.1 AA) |
| **Security Headers** | Vite dev server defaults | ❌ CSP, HSTS, etc. not configured |
| **Build/Deploy** | `npm run build` → static files | ❌ No production hosting pipeline |

**Critical:** The current frontend is a **demonstration interface only**. It does not connect to the backend API, does not implement authentication, and uses hardcoded sample data. All production frontend work is **greenfield**.

### 1.2 Current File Structure

```
frontend/
├── src/
│   ├── main.tsx                 # Entry point
│   ├── App.tsx                  # Root component (page routing via state)
│   ├── types.ts                 # TypeScript interfaces (Asset, Activity)
│   ├── data/
│   │   └── sampleData.ts        # Hardcoded sample assets/activity
│   ├── components/
│   │   ├── Sidebar.tsx          # Navigation sidebar
│   │   └── Topbar.tsx           # Top bar with search/menu
│   ├── pages/
│   │   ├── OverviewPage.tsx     # Dashboard with sample activity
│   │   ├── AssetsPage.tsx       # Asset table with sample data
│   │   └── ComingSoonPage.tsx   # Placeholder for other pages
│   └── styles.css               # Global styles
├── package.json
├── tsconfig.json
├── vite.config.ts
└── README.md
```

### 1.3 Current Pages (All Placeholders)

| Page ID | Title | Component | Status |
|---------|-------|-----------|--------|
| `overview` | Overview | `OverviewPage` | Sample activity feed |
| `security-operations` | Security Operations | `ComingSoonPage` | Placeholder |
| `assets` | Assets | `AssetsPage` | Sample asset table |
| `threat-detection` | Threat Detection | `ComingSoonPage` | Placeholder |
| `ai-analyst` | AI Analyst | `ComingSoonPage` | Placeholder |
| `vulnerability-management` | Vulnerability Management | `ComingSoonPage` | Placeholder |
| `incident-response` | Incident Response | `ComingSoonPage` | Placeholder |
| `file-security` | File Security | `ComingSoonPage` | Placeholder |
| `threat-intelligence` | Threat Intelligence | `ComingSoonPage` | Placeholder |
| `network-security` | Network Security | `ComingSoonPage` | Placeholder |
| `cloud-identity` | Cloud & Identity | `ComingSoonPage` | Placeholder |
| `administration` | Administration | `ComingSoonPage` | Placeholder |

---

## 2. Target Frontend Architecture

### 2.1 High-Level Architecture

```mermaid
flowchart TB
    subgraph Browser[Browser]
        SPA[React SPA]
        Auth[Auth Module\nOIDC PKCE + Session]
        API[API Client\nAxios/Fetch + Interceptors]
        State[State Management\nReact Query / Zustand]
        UI[UI Components\nDesign System]
    end

    subgraph Edge[Edge / Ingress]
        TLS[TLS Termination]
        WAF[Rate Limits / WAF]
        Static[Static Asset Hosting\nCDN]
    end

    subgraph Backend[Backend API]
        AuthAPI[Auth Endpoints\n/me, /tenants, /providers]
        DataAPI[Data Endpoints\nEvents, Alerts, Findings, Assets, ...]
        AIAPI[AI Gateway\n/investigate]
    end

    User --> Browser
    Browser --> Static
    Browser --> TLS --> AuthAPI
    Browser --> TLS --> DataAPI
    Browser --> TLS --> AIAPI
    Auth --> AuthAPI
    API --> DataAPI
    API --> AIAPI
    State --> API
    UI --> State
```

### 2.2 Technology Stack (Target)

| Layer | Technology | Rationale |
|-------|------------|-----------|
| **Framework** | React 19 + TypeScript | Current; mature ecosystem |
| **Build** | Vite | Current; fast HMR, optimized builds |
| **Routing** | React Router v7 | Declarative, protected routes, lazy loading |
| **State (Server)** | TanStack Query (React Query) | Caching, deduplication, background refetch, mutations |
| **State (Client)** | Zustand or React Context | Auth state, tenant context, UI preferences |
| **HTTP Client** | Axios or Fetch + Interceptors | Request/response interceptors for auth, errors |
| **Auth** | OIDC PKCE flow + `oidc-client-ts` | Secure SPA auth; token refresh; silent renew |
| **Forms** | React Hook Form + Zod | Validation, type safety |
| **UI Components** | Headless UI + Tailwind CSS or Radix + CSS Modules | Accessible primitives; customizable |
| **Charts/Visualization** | Recharts or Visx | SOC dashboards, timelines |
| **Testing** | Vitest + React Testing Library + Playwright | Unit, integration, E2E |
| **Accessibility** | axe-core + eslint-plugin-jsx-a11y | WCAG 2.1 AA compliance |

---

## 3. Authentication and Session Handling

### 3.1 OIDC PKCE Flow (Target)

```mermaid
sequenceDiagram
    participant User
    participant SPA
    participant IdP as Tenant IdP
    participant API as Backend

    User->>SPA: Clicks "Sign In"
    SPA->>SPA: Generate PKCE code_verifier/challenge
    SPA->>IdP: Redirect to /authorize\n(response_type=code, code_challenge, scope=openid profile email offline_access)
    IdP->>User: Login + Consent
    IdP->>SPA: Redirect with ?code=...
    SPA->>API: POST /api/v1/auth/token\n(code, code_verifier, redirect_uri)
    API->>IdP: Exchange code for tokens (backend-for-frontend)
    API-->>SPA: {access_token, refresh_token, id_token, expires_in}
    SPA->>SPA: Store tokens securely (memory + httpOnly cookie for refresh)
    SPA->>API: GET /api/v1/me (with access_token)
    API-->>SPA: Principal {user_id, tenant_id, permissions, ...}
    SPA->>SPA: Initialize tenant context, permissions
```

### 3.2 Token Storage Strategy

| Token | Storage | Rationale |
|-------|---------|-----------|
| **Access Token** | Memory (React state) + `Authorization` header | Never in localStorage/sessionStorage; XSS-safe |
| **Refresh Token** | httpOnly, Secure, SameSite=Strict cookie | CSRF-protected; not accessible to JS |
| **ID Token** | Memory (for user info) | Short-lived; not for API auth |

**CSRF Protection:** Double-submit cookie pattern — `csrf_token` in httpOnly cookie + `X-CSRF-Token` header on mutations.

### 3.3 Session Lifecycle

| Event | Behavior |
|-------|----------|
| **App Load** | Check for valid access token (memory) → if expired, silent refresh via refresh cookie |
| **Silent Refresh** | Background iframe/call to `/auth/refresh`; rotate access token |
| **Token Expiry** | Access token ~15 min; refresh token ~24 hr (configurable) |
| **Idle Timeout** | Track user activity; warn at 5 min; logout at 30 min (configurable) |
| **Explicit Logout** | Call `/auth/logout`; clear memory; clear refresh cookie; redirect to login |
| **Tenant Switch** | Re-fetch `/me` for new tenant; update permissions; preserve session |

---

## 4. Tenant Context and Role-Based Navigation

### 4.1 Tenant Context Model

```typescript
interface TenantContext {
  currentTenant: Tenant;           // { id, name, status }
  availableTenants: Tenant[];      // From /api/v1/tenants
  permissions: PermissionSet;      // From /api/v1/me
  switchTenant(tenantId: string): Promise<void>;
}

interface PermissionSet {
  canReadAssets: boolean;
  canCreateAssets: boolean;
  canManageAlerts: boolean;
  canManageFindings: boolean;
  canCreateIncidents: boolean;
  canExecuteActions: boolean;
  canManageMembers: boolean;
  canReadAudit: boolean;
  // ... granular permissions from backend
}
```

### 4.2 Role-Based Navigation

| Role | Visible Pages | Hidden Pages |
|------|---------------|--------------|
| `tenant_admin` | All | None |
| `security_analyst` | Overview, Security Operations, Assets, Threat Detection, AI Analyst, Incident Response, Threat Intelligence | Administration, Vulnerability Management, File Security, Network Security, Cloud & Identity |
| `asset_manager` | Overview, Assets | Security Operations, Threat Detection, AI Analyst, Incident Response, ... |
| `read_only` | Overview, Assets (read), Threat Intelligence (read) | All mutation pages |

**Implementation:** Route guards check `permissions` before rendering; navigation items filtered by permission.

---

## 5. Page Specifications (Vertical Slice Priority)

### 5.1 Overview / Dashboard (`overview`)

| Component | Data Source | Refresh |
|-----------|-------------|---------|
| **Alert Summary** | `GET /alerts?status=new&limit=5` | 30s background |
| **Critical Alerts** | `GET /alerts?severity=critical&status=new` | 30s |
| **Recent Activity** | `GET /events?limit=10` | 60s |
| **Asset Health** | `GET /assets?limit=5` | 5min |
| **AI Investigations Queue** | `GET /investigations?status=requested` | 30s |

### 5.2 Security Operations (`security-operations`)

| View | Component | Features |
|------|-----------|----------|
| **Alert Queue** | Virtualized table | Filter: status, severity, rule, time; Sort: detected_at; Actions: acknowledge, resolve, investigate |
| **Alert Detail** | Side panel / modal | Rationale, evidence refs, timeline, linked findings, AI investigate button, transition buttons |
| **Bulk Operations** | Multi-select | Acknowledge multiple, assign, export |

### 5.3 Alerts (`threat-detection` — alias for alert management)

| Feature | Implementation |
|---------|----------------|
| **List** | `GET /alerts` with filters, pagination |
| **Detail** | `GET /alerts/{id}` + evidence refs |
| **Transition** | `POST /alerts/{id}/transition` with `to_status`, `reason` |
| **History** | `GET /alerts/{id}/history` |
| **AI Investigation** | `POST /ai/investigate` with `alert_id`, `evidence_scope` |

### 5.4 Investigations (`ai-analyst`)

| View | Component | Data |
|------|-----------|------|
| **Investigation List** | Table | Status, alert, requested_by, requested_at, disposition |
| **Investigation Detail** | Structured view | Timeline, affected entities, evidence examined, behavioral comparisons, threat intel, MITRE mapping, findings, missing/conflicting evidence, recommendations, AI confidence |
| **Disposition Actions** | Buttons | Confirm Benign (requires confirmation), Escalate to Incident, Request More Evidence |

### 5.5 Cases / Incident Response (`incident-response`)

| View | Component | Features |
|------|-----------|----------|
| **Incident List** | Table | Status, severity, title, assigned, created_at |
| **Incident Detail** | Multi-tab | Overview, Timeline, Evidence, Tasks, Actions, Audit |
| **Task Management** | Kanban / List | Assign, status, due date |
| **Action Request** | Form | Action type, target, justification → approval workflow |
| **Approval Queue** | List | Pending approvals for user's role |

### 5.6 Assets (`assets`)

| Feature | Implementation |
|---------|----------------|
| **List** | Virtualized table; filter: type, lifecycle, criticality, search |
| **Detail** | Tabs: Overview, Identifiers, Relationships, Evidence, Audit |
| **Create/Edit** | Modal form; optimistic updates |
| **Relationships** | Graph view (Cytoscape or similar) |

### 5.7 Evidence Viewing

| Evidence Type | Viewer |
|---------------|--------|
| **Canonical Event** | JSON tree viewer with syntax highlighting |
| **Raw Payload** | Raw JSON / text viewer; download button |
| **Finding** | Structured view: summary, severity, confidence, evidence refs, rationale |
| **Investigation Output** | Structured investigation record (see §5.4) |
| **Audit Events** | Timeline view with actor, action, resource, outcome |

### 5.8 AI Findings Display

```typescript
interface AIFindingDisplay {
  finding: string;
  confidence: number;           // 0-1, color-coded
  supportingEvidence: EvidenceRef[];
  conflictingEvidence: EvidenceRef[];
  mitreTechnique?: { tactic: string; technique: string; id: string };
}
```

**Visual Rules:**
- Confidence ≥ 0.8: Green badge
- Confidence 0.5-0.8: Yellow badge
- Confidence < 0.5: Red badge
- Missing evidence: Warning icon
- Conflicting evidence: Alert icon

### 5.9 Approval Workflows

| Workflow | UI Pattern |
|----------|------------|
| **Alert Closure (Benign)** | Modal: "Confirm benign" + rationale text area → `POST /alerts/{id}/transition` |
| **Action Approval** | Approval queue page; detail modal with action details, risk assessment; Approve/Deny buttons |
| **Incident Closure** | Modal: "Close incident" + lessons learned text area → requires `incident_commander` role |

---

## 6. API Integration Layer

### 6.1 API Client Architecture

```typescript
// api/client.ts
const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || '/api/v1',
  timeout: 30000,
});

// Request Interceptor
api.interceptors.request.use((config) => {
  const token = getAccessToken(); // from memory
  if (token) config.headers.Authorization = `Bearer ${token}`;
  config.headers['X-Request-ID'] = crypto.randomUUID();
  return config;
});

// Response Interceptor
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    if (error.response?.status === 401) {
      // Attempt silent refresh
      const refreshed = await refreshAccessToken();
      if (refreshed) {
        error.config.headers.Authorization = `Bearer ${getAccessToken()}`;
        return api.request(error.config);
      }
      // Refresh failed → logout
      logout();
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);
```

### 6.2 React Query Integration

```typescript
// hooks/useAlerts.ts
export function useAlerts(filters: AlertFilters) {
  return useQuery({
    queryKey: ['alerts', filters],
    queryFn: () => api.get('/alerts', { params: filters }).then(r => r.data),
    staleTime: 30_000,
    refetchInterval: 30_000,
  });
}

export function useTransitionAlert() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ alertId, transition }) => 
      api.post(`/alerts/${alertId}/transition`, transition),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['alerts'] });
    },
  });
}
```

### 6.3 Error Handling

| Error Type | User Feedback | Recovery |
|------------|---------------|----------|
| **401 Unauthorized** | Silent refresh → if fails, redirect to login | Automatic |
| **403 Forbidden** | Toast: "Insufficient permissions" | None (contact admin) |
| **404 Not Found** | Toast: "Resource not found" | Navigate back |
| **409 Conflict** | Modal: "Conflict detected" + details | Retry / refresh |
| **422 Validation** | Inline field errors (forms) | Correct input |
| **503 Unavailable** | Banner: "Service temporarily unavailable" | Auto-retry (idempotent) |
| **Network Error** | Banner: "Connection lost. Retrying..." | Exponential backoff retry |

---

## 7. State Management

### 7.1 Server State (TanStack Query)

| Domain | Query Keys | Caching Strategy |
|--------|------------|------------------|
| **Alerts** | `['alerts', filters]` | 30s stale; background refetch |
| **Alert Detail** | `['alerts', alertId]` | 5min stale; cache forever |
| **Investigations** | `['investigations', filters]` | 30s stale |
| **Investigation Detail** | `['investigations', investigationId]` | 5min stale |
| **Incidents** | `['incidents', filters]` | 30s stale |
| **Assets** | `['assets', filters]` | 5min stale |
| **Asset Detail** | `['assets', assetId]` | 10min stale |
| **Findings** | `['findings', filters]` | 30s stale |
| **AI Models** | `['ai', 'models']` | 1hr stale |

### 7.2 Client State (Zustand)

```typescript
// store/authStore.ts
interface AuthState {
  principal: Principal | null;
  accessToken: string | null;
  csrfToken: string | null;
  setPrincipal: (p: Principal) => void;
  setTokens: (access: string, csrf: string) => void;
  clear: () => void;
}

// store/tenantStore.ts
interface TenantState {
  currentTenant: Tenant | null;
  availableTenants: Tenant[];
  setCurrentTenant: (t: Tenant) => void;
  setAvailableTenants: (ts: Tenant[]) => void;
}
```

---

## 8. Accessibility (WCAG 2.1 AA Target)

| Requirement | Implementation |
|-------------|----------------|
| **Keyboard Navigation** | All interactive elements focusable; logical tab order; skip links |
| **Screen Readers** | Semantic HTML; ARIA labels/descriptions; live regions for toasts/alerts |
| **Color Contrast** | 4.5:1 minimum; design tokens enforce contrast |
| **Focus Indicators** | Visible focus rings; not removed by CSS reset |
| **Form Labels** | Explicit `<label>` for every input; error messages linked via `aria-describedby` |
| **Tables** | `<th scope="col">`; row headers where appropriate |
| **Modals** | Focus trap; `aria-modal="true"`; restore focus on close |
| **Charts** | Text alternatives; data tables as fallback |
| **Testing** | `axe-core` in CI; manual screen reader testing (NVDA, VoiceOver) |

---

## 9. Frontend Security

### 9.1 Content Security Policy (Target)

```http
Content-Security-Policy:
  default-src 'self';
  script-src 'self' 'wasm-unsafe-eval';  # React dev tools in dev only
  style-src 'self' 'unsafe-inline';      # CSS-in-JS / Tailwind
  img-src 'self' data: https:;
  font-src 'self' data:;
  connect-src 'self' https://api.sentinel.example.com;  # API + IdP
  frame-src 'self';                      # Silent refresh iframe
  frame-ancestors 'none';
  base-uri 'self';
  form-action 'self';
```

### 9.2 Sensitive Data Handling

| Data Type | Handling |
|-----------|----------|
| **Access Tokens** | Memory only; never logged; never in Redux/devtools |
| **Refresh Tokens** | httpOnly cookie; never in JS |
| **PII (emails, IPs, hostnames)** | Mask in logs; display with user consent; truncate in lists |
| **Raw Evidence** | Download only via authorized API; not cached in browser |
| **AI Prompts/Responses** | Not logged; not stored in browser state beyond session |
| **Audit Data** | Read-only display; no client-side mutation |

### 9.3 XSS/Injection Prevention

| Vector | Mitigation |
|--------|------------|
| **User Input in HTML** | React auto-escapes; `dangerouslySetInnerHTML` banned |
| **URL Parameters** | Validated/sanitized before use |
| **JSON in HTML** | `JSON.stringify` + safe interpolation |
| **Markdown Rendering** | Sanitized (DOMPurify) if needed |
| **File Uploads** | Type validation; scanned; not executed |

---

## 10. Build, Deploy, and Operations

### 10.1 Build Pipeline

```yaml
# .github/workflows/frontend-build.yml (Conceptual)
jobs:
  build:
    steps:
      - npm ci
      - npm run lint          # ESLint + TypeScript + a11y
      - npm run test          # Vitest + RTL
      - npm run build         # Vite production build
      - npm run test:e2e      # Playwright against staging
      - upload artifact: dist/
```

### 10.2 Production Hosting

| Option | Description |
|--------|-------------|
| **Static Hosting + CDN** | `dist/` → S3/Cloudflare/GCS; `index.html` fallback for SPA routing |
| **Edge Functions** | Cloudflare Workers / Vercel Edge for auth checks, header injection |
| **Cache Strategy** | Assets: immutable (hash in filename); `index.html`: no-cache |

### 10.3 Environment Configuration

```typescript
// src/config.ts
export const config = {
  apiBaseUrl: import.meta.env.VITE_API_BASE_URL,
  authDomain: import.meta.env.VITE_AUTH_DOMAIN,
  clientId: import.meta.env.VITE_CLIENT_ID,
  redirectUri: import.meta.env.VITE_REDIRECT_URI,
  scopes: 'openid profile email offline_access',
  csrfCookieName: 'sentinel_csrf',
  refreshCookieName: 'sentinel_refresh',
} as const;
```

---

## 11. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| React 19 + TypeScript + Vite | **IMPLEMENTED** | `frontend/package.json`, `vite.config.ts` |
| Component Structure | **IMPLEMENTED** | `frontend/src/components/`, `pages/` |
| Sample Data Display | **IMPLEMENTED** | `frontend/src/data/sampleData.ts` |
| Client-Side Routing (via state) | **IMPLEMENTED** | `frontend/src/App.tsx` |
| Backend API Integration | **NOT IMPLEMENTED** | No API calls in codebase |
| OIDC Authentication | **NOT IMPLEMENTED** | No auth flow |
| Token Storage/Refresh | **NOT IMPLEMENTED** | No token handling |
| Tenant Context/Switching | **NOT IMPLEMENTED** | Single static tenant |
| RBAC Enforcement | **NOT IMPLEMENTED** | No permission checks |
| React Query / State Management | **NOT IMPLEMENTED** | `useState` only |
| Error Boundaries/Handling | **NOT IMPLEMENTED** | No error UI |
| Accessibility Audit | **NOT DONE** | Basic semantic HTML only |
| CSP / Security Headers | **NOT CONFIGURED** | Vite defaults only |
| Production Build Pipeline | **NOT CONFIGURED** | `npm run build` works locally |
| E2E Tests | **NOT IMPLEMENTED** | No Playwright config |

---

## 12. Open Decisions Blocking Frontend Architecture

| Decision | Impact | Status |
|----------|--------|--------|
| PO-01: First funded outcome | Prioritizes which pages/workflows to build first | **OPEN** |
| PO-02/03: Tenant/MSP model | Tenant switching, MSSP delegation UI | **OPEN** |
| PO-08: AI autonomy/data policy | AI investigation UI, data display scope | **OPEN** |
| ADR-010: API/UI/Reporting edge | API conventions, error format, pagination | **OPEN** |
| ADR-013: GRC content licensing | Compliance dashboard, evidence display | **OPEN** |
| ADR-016/017: Telemetry/SLO | Frontend error reporting, performance monitoring | **OPEN** |

---

## 13. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5.5, §10
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §5.5
- [Vertical Slice Definition](../phase-2/vertical-slice-definition.md) — §3, §5, §6
- [Identity and Authorization Architecture](../phase-2/identity-and-authorization-architecture.md) — §9, §10
- [API and Integration Contracts](../phase-2/api-and-integration-contracts.md) — §2, §6, §9, §11
- [Detection, Investigation, Response Design](../phase-2/detection-investigation-response-design.md) — §6, §8, §10
- Frontend implementation: `frontend/src/`
- Tests: None currently for frontend (greenfield)