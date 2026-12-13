# PHASE 1.1 BASELINE

- Baseline HEAD (remote main): 1ed064d197825215f50222ac9f64b7e3111050f8
- Local workspace: D:\tttt\Nabd-main (no git CLI available)
- Baseline tests: ruff PASS, py_compile PASS, pytest 120 passed (`--ignore=tests/test_pg_bucket.py`)

## Target findings (revalidated against current source)
- F-REMED-001: CONFIRMED. `nabd.py` built PoE RouterOS command by interpolating unvalidated `parent_port` and executed via SSH.
- F-REMED-002: CONFIRMED (partial controls existed). Cooldown/max_per_hour existed, but no dry-run, no strict port validation, no parent/port relationship validation, no action policy allowlist, no concurrency guard, no verified execution state model.
- F-REMED-003 / F-SSH-001: CONFIRMED for remediation path. `paramiko.AutoAddPolicy()` and system `ssh` fallback used `StrictHostKeyChecking=no` in PoE cycle.
- F-SSH-002: CONFIRMED. PoE cycle reused `config_backup.ssh` credentials.

## Scope limitation
- No real MikroTik/network devices contacted. No real SSH/PoE commands executed.
