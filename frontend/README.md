# SENTINEL AI dashboard

React + TypeScript + Vite dashboard for the five SENTINEL AI security domains. Every page uses live,
authenticated API data; there is no sample data.

| Domain | Page | Status |
|---|---|---|
| Asset Management | Assets | Live: list, filter, create, edit (optimistic version), retire, relationships |
| SIEM / Security Operations | Security Operations | Live: event feed with time filter and details, plus SentiQL search (needs the search service) |
| Detection & Correlation | Threat Detection | Live: alert queue by severity, details with why-it-fired, acknowledge/resolve/reopen with audited reasons, rule catalog |
| Incident Response | Incident Response | Live: open a case from an alert, linked alerts, open/close/reopen/cancel with reasons, recommendations with two-person approval |
| AI Analyst | AI Analyst | Live: evidence-grounded advice from a local model (Ollama) in alert/case details and an AI Analyst page; see docs/ai/LOCAL_MODEL.md |

## Sign-in

`src/auth.tsx` provides one sign-in layer for all pages:

- **Secure browser session** (when the backend runs with `SENTINEL_BFF_ENABLED=1`): Keycloak login with an HttpOnly session cookie and CSRF token.
- **Development access token** (when the browser session is disabled): paste a bearer token for the tenant. It is kept in memory only and cleared on reload. Allowed only on HTTPS or `localhost`.

All API calls go through `src/api.ts`, which adds the tenant, authentication and CSRF headers.

## Run

Requires Node.js 20.19+ or 22.12+. From this directory:

```bash
npm ci
npm run dev
```

Vite proxies `/api` to `http://127.0.0.1:8000`; set `SENTINEL_API_PROXY` to use another backend.

## Checks

```bash
npm run typecheck
npm run build
```

## End-to-end test (isolated, never live data)

From the repository root, with Playwright available:

```bash
bash tests/e2e/run.sh tests/e2e/assets.e2e.mjs
bash tests/e2e/run.sh tests/e2e/security-operations.e2e.mjs
bash tests/e2e/run.sh tests/e2e/threat-detection.e2e.mjs
bash tests/e2e/run.sh tests/e2e/incident-response.e2e.mjs
bash tests/e2e/run.sh tests/e2e/ai-analyst.e2e.mjs
bash tests/e2e/run.sh            # demo mode: try the dashboard yourself, prints test tokens
```

It starts `tests/e2e/e2e_server.py` (throwaway SQLite database, test users, locally signed tokens, `127.0.0.1` only, refuses to start without `SENTINEL_E2E=1`) and the Vite dev server, then drives the dashboard in a browser.

## SSH collector (real telemetry)

`tools/collector/ssh_collector.py` reads OpenSSH login events from the systemd journal and sends them as signed
collector-http-v1 events. See the usage block at the top of that file for one-time registration and running it.
