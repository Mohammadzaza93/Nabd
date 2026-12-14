# Phase 9 — Release Gate Matrix

| Gate | Current Evidence | Status | Blocking? | Required Closure |
|---|---|---|---:|---|
| Functional regression | Phase 7: full pytest 174 passed, 1 skipped, 0 failed (PG skip expected). py_compile/node/ruff pass. Phase 6/7 isolated API/export/map/dialog smokes. | PARTIALLY VERIFIED | No (for RC technical review) | Close remaining E2E mutating flows, role UI, edge-case exports before production claim |
| Authorization policy | Phase 7/8: code policy in `backend/core/auth.py`; tests pass; unauth/viewer/operator/admin sampled API evidence; operator device-create matches policy. | PARTIALLY VERIFIED (technical) / PENDING (product sign-off) | **Yes (governance)** | Product Owner approves current Operator device-management policy OR requests change |
| CSRF assessment | Phase 8: `_write_guard()` enforces JSON for POST/PUT, Origin mismatch 403, cross-site Sec-Fetch-Site 403; form POST 415; bad-origin DELETE/logout 403; SameSite=Strict cookie. No confirmed exploit. | PARTIALLY VERIFIED | Conditionally | Security/Product Owner accepts residual token-less risk OR requires defense-in-depth; fix Phase 7 report inconsistency by reference |
| Session security | Phase 7/8: login/logout invalidation/invalid cookie/HttpOnly/SameSite/Path verified over HTTP. Expiration/rotation not tested. Secure not verified over HTTPS. | PARTIALLY VERIFIED | Conditionally | Verify session expiration/rotation; verify HTTPS Secure cookie behavior |
| HTTPS/TLS | Phase 8: not executed (no openssl/TLS harness). HTTP only evidence exists. | NOT VERIFIED | **Yes for production deployment** | Run isolated HTTPS TLS test and confirm Secure cookie/login/logout/protected access; define deployment TLS/HSTS |
| PostgreSQL | Phase 8: not executed; psycopg unavailable; test_pg_bucket skipped by design. | NOT VERIFIED | **Yes if PostgreSQL is supported target** / Not applicable if SQLite-only | Declare supported DB; run isolated PG test with disposable DB if PG supported |
| Responsive regression | Phase 5: post-fix matrix PASS for required pages/widths; Phase 4 fixed header overflow root cause. Phase 7 did not rerun full matrix (no responsive code changes). | VERIFIED (for tested matrix scope) | No | Optional spot-check after any future UI change |
| Exports | Phase 7: reports CSV 200 downloaded/content Arabic header verified; reports HTML 200 valid HTML/table; events CSV 200; unauth 401. Edge cases/PDF binary not verified. | PARTIALLY VERIFIED | No (for RC) | Edge-case export tests; clarify PDF/print support |
| Security regression | Phase 7/8: authz sampled, static traversal 404, CSP/XFO/XCTO present, session invalidation, CSRF probe passes. Full sweep not done. | PARTIALLY VERIFIED | Conditionally | Close HTTPS/CSRF decision/session expiry/full auth sweep as needed |
| Product approval | No explicit Product Owner/Security Owner sign-off records in repo. | NOT VERIFIED | **Yes** | Obtain documented approvals for PD-001..PD-005 |

## Gate Summary
- **Verified:** Responsive regression (tested scope).
- **Partially verified:** Functional regression, authz technical behavior, CSRF, session (HTTP), exports, security regression.
- **Not verified:** HTTPS/TLS, PostgreSQL execution, product approval.
- **Blocking:** Product approval; HTTPS/TLS for production; PostgreSQL if PostgreSQL is a supported target.