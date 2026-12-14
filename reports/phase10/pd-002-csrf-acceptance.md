# PD-002 — CSRF Security Acceptance

## Evidence Reviewed
- `reports/phase8/csrf-final-assessment.md` (authoritative technical assessment)
- `reports/phase9/product-decision-register.md`
- `nabd.py::_write_guard()` behavior as documented by Phase 8.

## Existing Verified Controls
**Server-enforced (verified in Phase 8 isolated tests):**
- POST/PUT require JSON (`request.is_json`) else 415.
- Origin present and mismatched host => 403.
- No Origin but `Sec-Fetch-Site` cross-site (not `same-origin`/`none`) => 403.
- Bad-origin DELETE rejected (403). Bad-origin logout rejected (403).
- Form-urlencoded POST rejected (415).

**Browser-enforced/assisted (verified/configured):**
- Session cookie `nabd_session_*` with `HttpOnly`, `SameSite=Strict`, `Path=/` (Secure depends on HTTPS/request.is_secure).
- Browser supplies Origin/Sec-Fetch-Site in normal modern contexts.

## Untested / Residual Scenarios
- Requests with **no Origin and no Sec-Fetch-Site** pass guard (200 observed) and rely on SameSite/browser context.
- No independent CSRF token/double-submit/Origin-allowlist hardening for missing-header case.
- No full browser cross-site exploit PoC; no legacy/non-browser client matrix.
- HTTPS Secure cookie not verified (separate gate).

## Formal Security Owner Decision Check
- No explicit, attributable written Security Owner acceptance/rejection found in workspace or session.
- Phase 9 status: PENDING — SECURITY/PRODUCT OWNER DECISION REQUIRED.

## Decision
**PENDING — NO FORMAL DECISION AVAILABLE.**

| Option | Meaning | Status |
|---|---|---|
| ACCEPTED | Existing protections and residual risk formally accepted | NOT SELECTED (no formal acceptance) |
| REJECTED | Additional defense-in-depth required before production | NOT SELECTED (no formal decision) |
| PENDING | No formal decision available | **SELECTED** |

## Residual Risk (if later accepted)
- Low/Medium: token-less CSRF model; missing Origin+Sec-Fetch-Site requests rely on SameSite and endpoint method/content-type constraints. No confirmed exploit in tested scope.

## Required Action
Security Owner + Product Owner must issue explicit written decision. If REJECTED, authorize separate remediation (e.g., strict Origin handling for missing headers or CSRF token) with tests. **No security mechanism changed in Phase 10.**

## Release Impact
**Blocking for formal production acceptance** until accepted or remediated. RC may be reviewed only with explicit written risk acceptance.