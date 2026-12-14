# CSRF Final Assessment (Phase 8)

## Scope
Code inspection (`nabd.py` `_write_guard()`, `backend/api/auth.py`, frontend logout) + isolated Flask test-client checks on synthetic temp instance.

## Architecture (actual)
- Session cookie: `nabd_session_*`, `HttpOnly`, `SameSite=Strict`, `Path=/` (set in `backend/api/auth.py`). Secure depends on `request.is_secure`.
- Global write guard (`nabd.py::_write_guard`) used by registered API blueprints (devices/settings/alerts/events/scan/tools/notify/db/config backup/expiry/topology/agents/etc.).
- Guard behavior:
  1. For `POST`/`PUT`: requires `request.is_json` else `415 {"error":"أرسل البيانات بصيغة JSON"}`.
  2. If `Origin` header present and `urlparse(origin).netloc != request.host`: `403`.
  3. If no `Origin` but `Sec-Fetch-Site` present and not `same-origin`/`none`: `403`.

## Isolated evidence
| Case | Result |
|---|---:|
| Legit JSON POST (same test client, logged in) | 200 |
| JSON POST with no Origin and no Sec-Fetch-Site | 200 (guard allows; relies on SameSite) |
| Bad Origin (`https://evil.example`) JSON POST | 403 |
| Good Origin (`http://localhost`) JSON POST | 200 |
| Bad `Sec-Fetch-Site: cross-site` (no Origin) | 403 |
| `Sec-Fetch-Site: same-origin` (no Origin) | 200 |
| Form-urlencoded POST (`application/x-www-form-urlencoded`) | 415 |
| POST with non-JSON content type/body | 415 |
| DELETE with bad Origin | 403 (blocked before handler) |
| DELETE with no Origin | 404 (passed guard; resource not found) |
| Logout POST with bad Origin | 403 |

## Assessment
- **Not a confirmed "missing CSRF protection" defect.** There is layered server-side protection (JSON content-type for POST/PUT + Origin check + Sec-Fetch-Site check) plus `SameSite=Strict` cookie.
- **Browser-enforced / browser-dependent:** SameSite cookie behavior; Sec-Fetch-Site/Origin header presence.
- **Server-enforced:** JSON content-type requirement for POST/PUT; Origin mismatch rejection; cross-site Sec-Fetch-Site rejection.
- **Residual risks (low/medium, defense-in-depth):** requests lacking Origin and Sec-Fetch-Site are allowed by guard (common for non-browser/same-host clients); DELETE has no JSON body requirement (but protected by Origin/Sec-Fetch-Site/SameSite and not form-submit-able); no explicit CSRF token. No evidence of state-changing GET endpoints found in sampled review.

## Remediation
- No code change applied. Existing mechanism is consistent and not overlapping; adding a second token mechanism blindly could break legitimate clients.
- Recommended only by product/security decision: optional Origin/Referer allowlist hardening for requests missing both Origin and Sec-Fetch-Site on state-changing methods, or double-submit token for defense-in-depth.

## Verdict
**CSRF risk: mitigated by layered controls; no confirmed exploitable CSRF found in isolated checks. Residual defense-in-depth gap remains (informational/low-medium).**