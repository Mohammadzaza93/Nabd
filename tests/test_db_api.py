#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار مسارات قاعدة البيانات بعد نقلها إلى Blueprint مستقل."""
import importlib.util
import os
import pathlib
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-db-api-"))
os.environ["NABD_HOME"] = str(TMP)
os.environ["NABD_BACKUP_ENCRYPTION_KEY"] = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "d.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"]["password"] = ""
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text("name,ip,kind\nR1,192.0.2.1,router\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_db_api_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_db_api_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()
nabd.init_db()

api = nabd.app.test_client()


def check_read_only():
    st = api.get("/api/db/status").get_json()
    assert st["ok"] and st["settings"]["driver"] == "sqlite", st
    assert "password" not in st["settings"]["postgres"], st
    assert st["version"] == nabd.VERSION
    h = api.get("/api/db/health").get_json()
    assert h["ok"] and h["health"]["connected"], h
    b = api.get("/api/db/backups").get_json()
    assert b["ok"] and isinstance(b["backups"], list), b
    print("OK: status/health/backups read-only")


def check_backup_cycle():
    made = api.post("/api/db/backup", json={}).get_json()
    assert made["ok"], made
    name = made["name"]
    listed = api.get("/api/db/backups").get_json()["backups"]
    assert any(x["name"] == name for x in listed), listed

    dl = api.get(f"/api/db/backups/{name}/download")
    assert dl.status_code == 200 and dl.mimetype == "application/gzip", dl.status_code
    assert len(dl.data) > 0
    dl.close()

    assert api.get("/api/db/backups/evil.sh/download").status_code == 400
    assert api.get("/api/db/backups/nabd-20200101-000000-x.db.gz/download").status_code == 404
    assert api.delete("/api/db/backups/nabd-20200101-000000-x.db.gz").status_code == 404
    assert api.delete(f"/api/db/backups/{name}").get_json()["ok"]
    print("OK: backup create/list/download/delete + name validation")


def check_settings():
    r = api.post("/api/db/settings", json={"backup": {"keep_daily": 9, "dir": "bk"}})
    body = r.get_json()
    assert r.status_code == 200 and body["ok"], body
    assert body["restart_required"] is False, body
    raw = yaml.safe_load((TMP / "config.yaml").read_text(encoding="utf-8"))
    assert raw["database"]["backup"]["keep_daily"] == 9, raw["database"]
    assert raw["database"]["backup"]["dir"] == "bk", raw["database"]
    wd = api.post("/api/db/watchdog", json={}).get_json()
    assert wd["ok"] is False and "PostgreSQL" in wd["error"], wd
    print("OK: settings persist + watchdog guard on sqlite")


def check_write_guard():
    assert api.post("/api/db/backup", data="x").status_code == 415
    print("OK: non-JSON write rejected")


if __name__ == "__main__":
    check_read_only()
    check_backup_cycle()
    check_settings()
    check_write_guard()
    print("OK")
