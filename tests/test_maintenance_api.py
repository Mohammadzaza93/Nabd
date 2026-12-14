#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار مسارات الصيانة بعد نقلها إلى Blueprint مستقل."""
import importlib.util
import os
import pathlib
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-maint-api-"))
os.environ["NABD_HOME"] = str(TMP)
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "m.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"]["password"] = ""
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text("name,ip,kind\nR1,192.0.2.1,router\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_maint_api_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_maint_api_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()
nabd.init_db()
nabd.DEVS.update(nabd.load_devices())

api = nabd.app.test_client()


def check_schedule_crud():
    r = api.get("/api/maintenance/schedules")
    assert r.status_code == 200 and r.get_json()["ok"], r.get_json()
    assert r.get_json()["schedules"] == []

    assert api.post("/api/maintenance/schedules", json={}).status_code == 400
    assert api.post("/api/maintenance/schedules",
                    json={"scope": "R1", "weekday": 9}).status_code == 400
    assert api.post("/api/maintenance/schedules",
                    json={"scope": "R1", "start": "99"}).status_code == 400

    r = api.post("/api/maintenance/schedules",
                 json={"scope": "R1", "weekday": 1, "start": "02:30",
                       "duration_min": 45})
    body = r.get_json()
    assert r.status_code == 200 and body["ok"], body
    assert (body["scope"], body["weekday"], body["start_min"],
            body["duration_min"]) == ("R1", 1, 150, 45), body

    rows = api.get("/api/maintenance/schedules").get_json()["schedules"]
    assert len(rows) == 1 and rows[0]["scope"] == "R1", rows

    sid = rows[0]["id"]
    assert api.delete(f"/api/maintenance/schedules/{sid}").get_json()["ok"]
    assert api.get("/api/maintenance/schedules").get_json()["schedules"] == []
    print("OK: schedule CRUD + validation")


def check_device_maintenance():
    assert api.post("/api/devices/NOPE/maintenance",
                    json={"minutes": 5}).status_code == 404
    body = api.post("/api/devices/R1/maintenance", json={"minutes": 5}).get_json()
    assert body["ok"] and body["active"] is True, body
    assert nabd.suppressed("R1")
    body = api.post("/api/devices/R1/maintenance", json={"minutes": 0}).get_json()
    assert body["ok"] and body["active"] is False, body
    assert not nabd.suppressed("R1")
    print("OK: device maintenance on/off")


def check_write_guard():
    r = api.post("/api/maintenance/schedules", data="not-json")
    assert r.status_code == 415, r.status_code
    print("OK: write guard rejects non-JSON")


if __name__ == "__main__":
    check_schedule_crud()
    check_device_maintenance()
    check_write_guard()
    print("OK")
