#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات regression للإصلاحين الأمنيين الخاصين باللوحة والنسخ الاحتياطية."""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import yaml


ROOT = pathlib.Path(__file__).resolve().parent.parent


def _home_with_config(*, host, password=""):
    home = pathlib.Path(tempfile.mkdtemp(prefix="nabd-security-fixes-"))
    cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    cfg["dashboard"]["host"] = host
    cfg["dashboard"]["password"] = password
    cfg["dashboard"]["viewer_password"] = ""
    cfg["dashboard"]["operator_password"] = ""
    cfg["database"] = {
        "driver": "sqlite",
        "sqlite_path": "nabd.db",
        "backup": {"dir": "backups", "enabled": False},
    }
    cfg["snmp"]["enabled"] = False
    cfg["metrics"]["enabled"] = False
    (home / "config.yaml").write_text(
        yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8"
    )
    shutil.copy2(ROOT / "devices.example.csv", home / "devices.csv")
    return home


def test_external_dashboard_without_password_is_rejected_before_initialization():
    home = _home_with_config(host="0.0.0.0")
    script = """
import sys
sys.path.insert(0, sys.argv[1])
import nabd
nabd.bootstrap()
"""
    env = dict(os.environ, NABD_HOME=str(home))
    result = subprocess.run(
        [sys.executable, "-c", script, str(ROOT)],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode != 0
    assert "dashboard.password" in result.stderr
    assert not (home / "nabd.db").exists()


def test_backup_download_is_admin_only():
    home = _home_with_config(host="127.0.0.1", password="admin-pass")
    cfg = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    cfg["dashboard"].update(
        viewer_password="viewer-pass", operator_password="operator-pass"
    )
    (home / "config.yaml").write_text(
        yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8"
    )
    script = """
import gzip
import pathlib
import sys
sys.path.insert(0, sys.argv[1])
import nabd
nabd.bootstrap()
nabd.init_db()
name = "nabd-20261222-120000-manual.db.gz"
path = pathlib.Path(nabd.DBM.backup_dir)
path.mkdir(parents=True, exist_ok=True)
with gzip.open(path / name, "wb") as f:
    f.write(b"backup")

def login(password):
    client = nabd.app.test_client()
    response = client.post("/api/login", json={"password": password})
    assert response.status_code == 200, response.get_data(as_text=True)
    return client

url = "/api/db/backups/" + name + "/download"
assert nabd.app.test_client().get(url).status_code == 401
assert login("viewer-pass").get(url).status_code == 403
assert login("operator-pass").get(url).status_code == 403
assert login("admin-pass").get(url).status_code == 200
print("ok")
"""
    env = dict(os.environ, NABD_HOME=str(home))
    result = subprocess.run(
        [sys.executable, "-c", script, str(ROOT)],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith("ok")
