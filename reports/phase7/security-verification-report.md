# Security Verification Report (Phase 7)

## Authentication / Authorization
- Unauth protected API requests: 401 (sampled: devices/events/alerts/settings/exports). PASS.
- Viewer/operator denied admin-only endpoints: `/api/settings` 403, `/api/agents/status` 403. PASS.
- Viewer denied mutating device create: 403. PASS.
- Operator device create returned 200: consistent with current code policy (not in deny prefixes) — policy confirmation needed, not confirmed vulnerability.
- Admin role can access settings/agents status. PASS.

## Session
- Cookie: HttpOnly, SameSite=Strict, Path=/, port-scoped session cookie name. PASS.
- Logout JSON invalidates session (after logout 401). PASS.
- Invalid cookie rejected. PASS.
- Secure flag absent over HTTP (expected by `request.is_secure`); HTTPS deployment behavior NOT TESTED.

## CSRF
- No explicit CSRF token/Origin enforcement observed. SameSite=Strict present. Defense-in-depth gap (Medium informational), not blindly changed.

## Static assets / path exposure
- `/static/` exempt from auth by design (needed for login assets). Static contents only: `app.css`, `app.js`, `qrcode.min.js`, vendor bootstrap css/js.
- Traversal probes: `/static/../config.yaml` and `/static/../nabd.db` => 404. PASS.
- No secrets/config/db/backups found under static.

## HTTP security headers
- CSP self-only, no CDN. X-Frame-Options SAMEORIGIN. X-Content-Type-Options nosniff. PASS.
- CSP still allows `unsafe-inline` for script/style (pre-existing; not weakened).

## Error handling / info disclosure
- No stack trace/secret leakage observed in sampled responses. NOT FULLY TESTED.

## Not tested
- Full endpoint authorization sweep, CSRF exploitability, rate limiting, TLS/HSTS deployment, session expiration/rotation, cache-control for authenticated pages, exhaustive error-path leakage.
