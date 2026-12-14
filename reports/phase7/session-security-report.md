# Session Security Report (Phase 7)

## Scope
Isolated temp instance (127.0.0.1:18091), temp admin/viewer/operator env passwords (not recorded). No production access.

## Evidence
- Login (`POST /api/login`, JSON): 200, role=admin.
- Session cookie set: `nabd_session_18091` (port-scoped name), `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure` not set on HTTP (request.is_secure false). Matches code in `backend/api/auth.py`.
- Protected endpoint before logout (`GET /api/settings`): 200.
- Logout with JSON body (`POST /api/logout`, `Content-Type: application/json`, `{}`): 200.
- Protected endpoint after JSON logout: 401.
- Invalid session cookie (`nabd_session_18091=bogus`): 401.
- Wrong password login: 401.

## Logout request-format finding
- `POST /api/logout` with empty body / no JSON content-type returned 415 in isolated probe.
- Frontend (`static/app.js`) sends logout correctly as JSON: `fetch("/api/logout", {method:"POST", headers:{"Content-Type":"application/json"}, body:"{}"})`.
- Therefore Phase 6 "logout 415" is explained as **test request-format mismatch**, not a confirmed app defect.

## Session behavior checked
| Check | Result |
|---|---|
| Login success (admin/viewer/operator roles issued) | PASS (roles observed) |
| Invalid credentials | PASS (401) |
| Session cookie created | PASS |
| HttpOnly | PASS |
| SameSite=Strict | PASS |
| Secure on HTTP | Not set (expected); HTTPS-only behavior NOT TESTED |
| Path | PASS (`/`) |
| Logout invalidates session | PASS (JSON logout) |
| Protected API after logout | PASS (401) |
| Reuse invalid/old cookie | PASS (401) |
| Session expiration / rotation | NOT TESTED |
| Browser refresh behavior | NOT TESTED |

## Risks / notes
- Secure flag depends on `request.is_secure`; on plain HTTP it is absent (acceptable locally, must be Secure behind HTTPS deployment).
- No CSRF token observed; SameSite=Strict provides partial mitigation (see CSRF report).
