# HTTPS Session Validation (Phase 8)

## Result
**NOT EXECUTED (local TLS tooling/setup not available in-session).**

## What was verified (HTTP, isolated)
- Session cookie: `HttpOnly`, `SameSite=Strict`, `Path=/`, port-scoped name.
- `Secure` attribute not set over HTTP (consistent with `request.is_secure` logic).
- Logout JSON invalidates session (protected endpoint returns 401 after logout).
- Invalid session cookie rejected (401).

## Not verified
- `Secure` flag behavior over real HTTPS.
- HSTS/TLS deployment behavior.
- Browser cookie handling over HTTPS.

## Constraint
- `openssl` not found in PATH; no safe local cert/TLS harness prepared. No production TLS config used.

## Required for closure
Run isolated local HTTPS (self-signed cert) and confirm Set-Cookie includes `Secure` when `request.is_secure` is true, plus login/logout/protected-access behavior over HTTPS.