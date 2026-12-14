# PD-001 — Operator Device-Management Approval

## Subject
Operator permissions for device management via `/api/devices*`.

## Current Verified Behavior (evidence)
- Code policy (`backend/core/auth.py`): Admin=all; Viewer=read-only and blocked from admin-only prefixes; Operator=allowed except admin-only prefixes (`/api/settings`, `/api/db/`, `/api/tokens`, `/api/mfa`, `/api/config-backups`, `/api/agents`).
- `/api/devices*` is **not** in admin-only/deny prefixes; therefore Operator can manage devices under current implementation.
- API evidence (Phase 7, isolated): Viewer POST `/api/devices` = 403; Operator POST `/api/devices` = 200; Admin allowed by policy (admin mutation not executed to avoid side effect).
- Tests: `tests/test_authz_matrix.py` passed (Phase 7/8 full suite 174 passed, 1 skipped).

## Formal Approval Check
- Searched workspace for approval/signoff/owner decision artifacts outside Phase 8/9 reports: **none found**.
- Phase 9 recorded PD-001 as **PENDING — PRODUCT OWNER APPROVAL REQUIRED**.
- No explicit, attributable written Product Owner approval was provided in this session/repo.

## Decision
**PENDING — NO FORMAL APPROVAL AVAILABLE.**

| Option | Meaning | Status |
|---|---|---|
| APPROVED | Retain current Operator device-management permissions | NOT SELECTED (no formal approval) |
| REJECTED | Restrict permissions in a separately authorized development task | NOT SELECTED (no formal decision) |
| PENDING | No formal approval available | **SELECTED** |

## Required Action
Product Owner must issue explicit written approval (approved/rejected) with identity/date/scope. If REJECTED, authorize a separate development task to change `backend/core/auth.py`, API/UI/tests; **no authorization rule changed in Phase 10**.

## Release Impact
**Blocking (governance).** Technical behavior is verified; product acceptance is not granted.