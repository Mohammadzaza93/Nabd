# Operator Policy Sign-off (Phase 8)

## Current implemented policy (code evidence)
Source: `backend/core/auth.py`, `tests/test_authz_matrix.py` (passing).

| Capability | Admin | Operator | Viewer |
|---|---:|---:|---:|
| View dashboard/devices/events/alerts/reports (read) | Yes | Yes | Yes (read-only) |
| Create/update/delete devices (`/api/devices*`) | Yes | Yes (current code) | No |
| Settings (`/api/settings`) | Yes | No | No |
| DB/backup/MFA/tokens/agents/config-backups admin endpoints | Yes | No | No |
| Exports/read GET endpoints (non-admin-only) | Yes | Yes | Yes |

## Phase 6/7 observation
- `POST /api/devices` returned 200 for Operator and 403 for Viewer in isolated probes. This matches code policy and passing tests.

## Security/product consequences
- Allowing Operator to manage devices means Operators can add/modify/delete monitored assets (operational impact/integrity risk) but cannot change global settings, secrets/tokens, backups, agents admin endpoints, or MFA/DB admin prefixes.
- This may be intended for NOC/operator workflows; it is not an authorization bypass.

## Sign-off status
- **Technical verification:** complete (behavior matches implementation/tests).
- **Product-owner approval:** **REQUIRED / PENDING** (repository does not contain explicit product-owner approval for this exact permission boundary).
- No code/policy change made.

## Required decision
Product owner must explicitly confirm one of:
1. **Approve current policy:** Operator may create/update/delete devices.
2. **Restrict policy:** make device mutations admin-only (or a new permission model), update `backend/core/auth.py`, API guards, UI, and tests.