# PostgreSQL Validation (Phase 8)

## Result
**NOT EXECUTED (environment unavailable).**

## Evidence
- Python in this environment could not import `psycopg`/`psycopg2` (`ModuleNotFoundError: No module named 'psycopg2'`).
- `tests/test_pg_bucket.py` is now pytest-collectible and explicitly skips with reason when `NABD_TEST_DB_DRIVER` is not postgres: `SKIPPED [1] ... set NABD_TEST_DB_DRIVER=postgres to run this PostgreSQL-only test`.
- Full suite result: 174 passed, 1 skipped, 0 failed.

## Safety
- No PostgreSQL service installed/configured.
- No production DB used.

## Required for closure
Run in an isolated disposable PostgreSQL environment with driver installed:
- `set NABD_TEST_DB_DRIVER=postgres` (and required DB connection env/config for test harness)
- `python -m pytest -q tests/test_pg_bucket.py` 

Until then, keep conditional skip.