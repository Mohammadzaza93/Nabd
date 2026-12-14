# Authorization Policy Report (Phase 7)

## Scope
Isolated code/test review + isolated API verification on temp Nabd instance (127.0.0.1:18091, synthetic config/db, temp env passwords not recorded).

## Policy source (code)
- `backend/core/auth.py`
  - Roles: `admin`, `operator`, `viewer`.
  - `ADMIN`: allowed for all endpoints/methods.
  - `VIEWER`: read-only only (`GET/HEAD/OPTIONS`) and **not** under `ADMIN_ONLY_PREFIXES`.
  - `OPERATOR`: allowed except `OPERATOR_DENY_PREFIXES`.
  - `ADMIN_ONLY_PREFIXES = OPERATOR_DENY_PREFIXES = ("/api/settings", "/api/db/", "/api/tokens", "/api/mfa", "/api/config-backups", "/api/agents")`.
- `tests/test_authz_matrix.py` passed in full suite (174 passed, 1 skipped total run).

## Role matrix (expected by code)
| Action | Admin | Operator | Viewer |
|---|---:|---:|---:|
| View devices/events/alerts/reports | Allow | Allow | Allow (read-only) |
| Create/update/delete devices (`/api/devices*`) | Allow | Allow (not in deny prefixes) | Deny (403) |
| View settings (`/api/settings`) | Allow | Deny (403) | Deny (403) |
| Modify settings (`/api/settings`) | Allow | Deny (403) | Deny (403) |
| View/manage agents (`/api/agents*`) | Allow | Deny (403) | Deny (403) |
| DB/config backup/MFA/tokens endpoints | Allow | Deny (403) | Deny (403) |
| Export reports/events (read GET) | Allow | Allow | Allow |
| Administrative actions (admin-only prefixes) | Allow | Deny | Deny |

## Actual isolated API evidence
| Request | Unauth | Viewer | Operator | Admin |
|---|---:|---:|---:|---:|
| POST /api/login | 200 role returned | 200 viewer | 200 operator | 200 admin |
| GET /api/devices | 401 | 200 | 200 | 200 |
| GET /api/events?limit=5 | 401 | 200 | 200 | 200 |
| GET /api/alerts | 401 | 200 | 200 | 200 |
| GET /api/settings | 401 | 403 | 403 | 200 |
| GET /api/agents/status | N/T | 403 | 403 | 200 |
| GET /api/reports/export?range=24h | 401 | 200 | 200 | 200 |
| GET /api/events/export?range=24h | 401 | 200 | 200 | 200 |
| POST /api/settings | 401 | 403 | 403 | SKIPPED (side effect) |
| POST /api/devices | 401 | 403 | 200 | SKIPPED (side effect) |
| POST /api/backup/run | N/T | 403 | 404 | N/T |
| DELETE /api/devices/any | N/T | 403 | 404 | N/T |

## Conclusion
- The Phase 6 observation (`POST /api/devices` returns 200 for Operator, 403 for Viewer) is **consistent with the current implemented policy** in `backend/core/auth.py` and passing authz tests. It is **not a confirmed defect**.
- Product-policy ambiguity remains only if business intent differs from code: "Can Operator manage devices?" Code says YES. If business wants NO, that is a product decision requiring explicit policy change + tests.

## Unresolved decisions
- Confirm with product owner whether Operator should be allowed to create/update/delete devices. Current code/tests allow it.
- Operator received 404 for `/api/backup/run` and `DELETE /api/devices/any` in probe; 404 does not prove authorization decision (path/method/resource). NOT TESTED for policy conclusion.
