"""Security headers on every API response (H1 / OWASP ZAP findings).

- X-Content-Type-Options: nosniff - browsers never guess a different content type
  (stops JSON being run as HTML/script).
- X-Frame-Options: DENY + CSP frame-ancestors 'none' - no clickjacking.
- Content-Security-Policy: default-src 'none' - API responses may load nothing.
  The interactive docs (only when SENTINEL_API_DOCS=1) need their own scripts,
  so /docs and /redoc get no CSP.
- Referrer-Policy: no-referrer, Permissions-Policy: no powerful features.
- Cache-Control: no-store on /api/ responses unless a route set its own - tenant
  data must not stay in shared or browser caches.
- Strict-Transport-Security only when the request arrived over HTTPS.
"""
from __future__ import annotations

_COMMON = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
)
_CSP = (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
_DOC_PATHS = ("/docs", "/redoc")


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        https = scope.get("scheme") == "https"

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {name.lower() for name, _ in headers}
                extra = list(_COMMON)
                if not path.startswith(_DOC_PATHS):
                    extra.append(_CSP)
                if path.startswith("/api/"):
                    extra.append((b"cache-control", b"no-store"))
                if https:
                    extra.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                headers += [(name, value) for name, value in extra if name not in present]
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def api_docs_enabled(environ) -> bool:
    """Interactive docs and the OpenAPI document are off unless explicitly enabled (audit F5)."""
    return environ.get("SENTINEL_API_DOCS", "0") == "1"
