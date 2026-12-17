# Browser sign-in (SSO) at https://sentinel.test (G2.1)

The dashboard is served over HTTPS by Caddy (user service `sentinel-web`, 127.0.0.1:18444) and reached at
`https://sentinel.test` (127.0.0.2:443, forwarded by the root socket `sentinel-web-proxy.socket`). Signing in
redirects to Keycloak (authorization code + PKCE S256, client `sentinel-web`); the API keeps the token server-side
and gives the browser only an opaque `__Host-sentinel-session` cookie (HttpOnly, Secure, SameSite=Lax) plus a
CSRF token. Nothing in the page can read the token.

## Setup (once)

1. `python3 tools/ops/sso_setup.py --dry-run`, then `python3 tools/ops/sso_setup.py` (normal user; idempotent).
2. `sudo bash tools/ops/sso_root_setup.sh` (hosts entry `127.0.0.2 sentinel.test` + port 443 socket).
3. Trust the local CA in the browser once (it also covers `sentinel-idp.test`):
   copy `~/.config/sentinel-ai/idp-tls/ca.pem` to `~/Downloads/sentinel-local-ca.pem` (public certificate, not a secret),
   then Firefox → Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import →
   tick "Trust this CA to identify websites".
4. Open `https://sentinel.test`, enter the tenant (`tenant_default`), sign in with your Keycloak user.

## Security notes

- The local Keycloak resolves to loopback; the API accepts it only through the existing local-identity exception
  (`SENTINEL_LOCAL_IDP_ENABLED=1`, development only, never with deployment transport, dedicated CA as the only trust
  anchor). Any other issuer keeps the public-address (SSRF) check. Test: `tests/test_browser_auth.py`.
- Dashboard CSP allows only its own origin (no third-party scripts, fonts or frames); the Google Fonts import was
  removed so analysts' browsers make no third-party requests. API responses keep their strict headers.
- Caddy is the official release, verified against its published SHA-512 checksum before installation.
