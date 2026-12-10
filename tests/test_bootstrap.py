#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PR26: ``import nabd`` must not read config, open the database or build the app.

هذه الاختبارات تحمي بند 2.8 «نقطة دخول خفيفة»: تُؤجَّل كل الآثار الجانبية إلى
``bootstrap()`` الذي يستدعيه ``main()`` بدل تنفيذها وقت الاستيراد.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _home_with_example_config():
    home = pathlib.Path(tempfile.mkdtemp(prefix="nabd-bootstrap-"))
    shutil.copy2(ROOT / "config.example.yaml", home / "config.yaml")
    shutil.copy2(ROOT / "devices.example.csv", home / "devices.csv")
    return home


def test_import_has_no_config_db_or_app_side_effects():
    home = _home_with_example_config()
    script = """
import os, sys, threading
sys.path.insert(0, sys.argv[1])
import nabd
print("state_ready", int(nabd._STATE_READY))
print("app_ready", int(nabd._APP_READY))
print("app_in_namespace", int("app" in vars(nabd)))
print("db_exists", int(os.path.exists(os.path.join(os.environ["NABD_HOME"], "nabd.db"))))
print("worker_threads", int(any(t.name in {"monitor", "snmp", "telegram", "web"} for t in threading.enumerate())))
"""
    env = dict(os.environ, NABD_HOME=str(home))
    result = subprocess.run(
        [sys.executable, "-c", script, str(ROOT)],
        env=env, cwd=str(ROOT), capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    values = dict(
        line.split(" ", 1) for line in result.stdout.strip().splitlines() if " " in line
    )
    assert values["state_ready"] == "0", values
    assert values["app_ready"] == "0", values
    assert values["app_in_namespace"] == "0", values
    assert values["db_exists"] == "0", values
    assert values["worker_threads"] == "0", values


def test_bootstrap_builds_state_and_app_on_demand():
    home = _home_with_example_config()
    script = """
import os, sys
sys.path.insert(0, sys.argv[1])
import nabd
nabd.bootstrap()
rules = {r.endpoint for r in nabd.app.url_map.iter_rules()}
assert nabd._STATE_READY and nabd._APP_READY
assert "observability.healthz" in rules, sorted(rules)[:5]
print("ok", len(rules))
"""
    env = dict(os.environ, NABD_HOME=str(home))
    result = subprocess.run(
        [sys.executable, "-c", script, str(ROOT)],
        env=env, cwd=str(ROOT), capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().startswith("ok ")
