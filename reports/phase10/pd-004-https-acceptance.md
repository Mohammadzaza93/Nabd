# PD-004 — HTTPS/TLS Verification & Acceptance

## Evidence Reviewed
- `reports/phase8/https-session-validation.md`
- `reports/phase7/session-security-report.md`
- `reports/phase9/product-decision-register.md` (PD-004)

## Previously Verified (HTTP only, isolated)
- Session cookie: `HttpOnly`, `SameSite=Strict`, `Path=/`, port-scoped name.
- `Secure` not set over HTTP (expected because `request.is_secure` false).
- Login 200; logout JSON invalidates session; protected endpoint after logout 401; invalid cookie 401.

## HTTPS/TLS Verification Attempt (Phase 10)
- Isolated TLS environment availability: **NOT AVAILABLE**.
- `openssl` in PATH: not found (`where.exe openssl` => not found).
- Python psycopg irrelevant; no cert/TLS harness present.
- No isolated TLS environment was configured (prohibited without explicit authorization; also no tooling available).

## Actual HTTPS Tests Executed
**None.**

## Not Verified
- Secure cookie attribute over real HTTPS.
- HttpOnly/SameSite behavior over real HTTPS (expected unchanged, but not executed).
- Login/logout/session invalidation over HTTPS.
- Session expiration over HTTPS.
- HSTS/TLS cert/chain/cipher/deployment config.

## Decision
**NOT VERIFIED / PENDING.**

## Required Evidence to Close
1. Isolated TLS environment (self-signed/local cert acceptable for verification) with app running behind HTTPS.
2. Capture Set-Cookie over HTTPS showing `Secure` (and HttpOnly/SameSite/Path).
3. Verify login, protected API access, logout invalidation, invalid-cookie rejection over HTTPS.
4. Verify intended deployment TLS termination/proxy behavior and HSTS policy.
5. Formal Security/DevOps acceptance for production HTTPS requirement.

## Release Impact
**Blocking for Production Deployment Readiness.** Not blocking local trusted demo evidence except as documented risk. No TLS configured, no production access.