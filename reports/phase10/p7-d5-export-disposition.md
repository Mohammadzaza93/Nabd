# P7-D5 — Export Content-Type Disposition

## Issue
Duplicate `charset=utf-8` in export `Content-Type` for some exports.

## Evidence
- Phase 7 defect register: P7-D5 (Low, cosmetic, OPEN).
- Phase 7 export validation: Reports CSV and Events CSV returned `text/csv; charset=utf-8; charset=utf-8`; Reports HTML returned `text/html; charset=utf-8; charset=utf-8`.
- Functional evidence: exports returned 200, correct disposition/filenames, valid Arabic UTF-8 content/headers; CSV downloaded and readable in isolated test. No client incompatibility was observed in tested scope.

## Impact Assessment
- **Client compatibility:** no incompatibility observed in tested evidence. Duplicate charset parameter is cosmetic/minor; most clients tolerate it.
- **Security/data integrity:** no impact evidenced.
- **User impact:** low.

## Decision
**PASS WITH ACCEPTED RISK (MINOR / COSMETIC) — pending formal Release Manager acceptance.**

Rationale: issue is cosmetic and does not block functional export use in tested scope. No source code change made in Phase 10.

## Required Action
Release Manager/Product Owner may formally accept as known minor issue for RC, or schedule low-risk fix in separate authorized maintenance task.

## Release Impact
**Non-blocking** (cosmetic).