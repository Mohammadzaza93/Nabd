# BASELINE_REPORT

## Scope
- Repository (local): `D:\tttt\Nabd-main`
- Remote: https://github.com/Mohammadzaza93/Nabd
- HEAD (remote main, verified via GitHub API): `1ed064d197825215f50222ac9f64b7e3111050f8` ("Fix device delete returning 404 after success (#103)")
- Baseline date: 2026-12-12 (local environment)
- Branch (local): not a git checkout in this workspace (`git` command unavailable in PATH)

## Environment
- OS: Windows (win32)
- Python: 3.13.2
- Docker: not available in this environment (`docker` command not found)
- Node.js: not evaluated (no frontend build pipeline observed)

## Dependencies (selected, installed)
- Flask 3.1.3
- waitress 3.0.2
- PyYAML 6.0.4
- paramiko 5.1.0
- cryptography 51.0.1

## Tooling
- ruff 0.17.6
- pytest 9.2.0
- bandit: not installed
- pip-audit: not installed

## Baseline test/static results (before fixes in this audit session)
- `python -m ruff check .` => **PASS** ("All checks passed!")
- `python -m py_compile nabd.py snmp.py db.py discover.py docker_entrypoint.py` => **PASS**
- `python -m pytest -q --ignore=tests/test_pg_bucket.py` => **PASS** (120 passed in 15.28s)
- `python tests/test_pg_bucket.py` (no NABD_TEST_DB_DRIVER=postgres) => **SKIP** by test design ("SKIP: set NABD_TEST_DB_DRIVER=postgres...")

## Existing warnings/failures observed
- No failing tests in baseline pytest run.
- `tests/test_pg_bucket.py` exits with `sys.exit(0)` when not configured for PostgreSQL; this breaks pytest collection unless ignored (test is designed as script/CI-step).
- Docker-based checks not executed (Docker unavailable).
- Security scanners (bandit/pip-audit) not installed/executed.

## Project structure (high level)
- `nabd.py` — main monolith entry/runtime wiring (Flask app, monitor loops, auth helpers, integrations, route registration).
- `backend/` — modularized APIs/services/core (blueprints, device store, tools, topology, security scan, etc.).
- `collector/` — collector/probes/scheduler components.
- `web/` — HTML pages/templates (dashboard/login HTML strings).
- `static/` — frontend JS/CSS/assets (`app.js`, `app.css`, PWA assets, QR lib).
- `db.py` — DB manager (SQLite/PostgreSQL), schema init/migrations helpers.
- `snmp.py` — internal SNMP client.
- `discover.py` — RouterOS discovery.
- `nabd_agent.py` — remote agent.
- `tests/` — pytest/script tests.
- `.github/workflows/ci.yml` — CI checks.

## Architecture/entry points (initial)
- Primary runtime entrypoint: `nabd.py` (`main()` -> bootstrap/init/start threads + web supervisor).
- Web app is global Flask `app` registered via `_init_app()` / `_register_nabd_blueprints()`.
- Auth guard: `_auth()` before_request in `nabd.py` (session cookie + token role + basic auth fallback).
- Role model: `backend/core/auth.py` (ADMIN/OPERATOR/VIEWER; allowlists by method+path).
- Remote agent endpoints: `backend/api/agents.py` (`/api/agents/status`, `/api/agents/config-template`, `/api/agent/config`, `/api/agent/ingest`).
- Agent ingest/config logic: `nabd.py` (`_agent_token_ok`, `agent_ingest`, `agent_get_config`, `agents_status`).
- SSH usage: `nabd.py` (`ssh_test_device`, config backup SSH, PoE cycle), `discover.py` (ssh_discover), `backend/services/tools.py` (SSH reboot).
- Auto-remediation: `nabd.py` (`check_auto_remediation`, `AUTO_REMEDIATION_STATE`) with actions `webhook`, `reboot`, `poe_cycle`.

## Initial technical risks (to validate in Phase 1)
- Authorization depends on path-prefix allowlists in `_auth`/`auth.allowed`; risk of missing/incorrectly scoped endpoints.
- Remote agent auth is token-only and agent identity is accepted from request payload/query; risk of cross-agent identity misuse if token is shared/mis-scoped.
- SSH host key verification is disabled (`AutoAddPolicy` / `StrictHostKeyChecking=no`) in multiple places.
- Config backup files are stored under local `backups/` and served by name; path handling needs validation review.
- Auto-remediation `poe_cycle` builds RouterOS command with interpolated `parent_port`; command-injection/input-validation risk.
- SNMP client performs UDP request/response without source-IP/port validation; spoofing/mismatch risk.
- Docker/deployment hardening not verified (Docker unavailable).

## Notes
- No production systems were accessed. No real network devices were contacted. No commits/pushes/deployments performed.
