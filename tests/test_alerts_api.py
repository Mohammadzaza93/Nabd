#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار مسارات التنبيهات والبث الحي بعد نقلها إلى Blueprint مستقل."""
import importlib.util
import os
import pathlib
import sys
import tempfile
import time

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-alerts-api-"))
os.environ["NABD_HOME"] = str(TMP)
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "al.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"]["password"] = ""
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text("name,ip,kind\nDOWN1,192.0.2.9,switch\n",
                                 encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_alerts_api_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_alerts_api_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()
nabd.init_db()
nabd.DEVS.update(nabd.load_devices())
nabd.DEVS["DOWN1"].update(eff="down", raw="down", since=time.time() - 120)

api = nabd.app.test_client()
KEY = "device:DOWN1"


def check_list():
    data = api.get("/api/alerts").get_json()
    assert isinstance(data.get("alerts"), list), data
    keys = {a["key"] for a in data["alerts"]}
    assert KEY in keys, keys
    alert = next(a for a in data["alerts"] if a["key"] == KEY)
    assert alert["severity"] == "critical" and not alert["acked"], alert
    print("OK: /api/alerts lists the down device")


def check_ack_validation():
    assert api.post("/api/alerts/ack", json={}).status_code == 400
    assert api.post("/api/alerts/ack",
                    json={"key": "x" * 201}).status_code == 400
    bad = api.post("/api/alerts/ack", json={"key": KEY, "status": "bogus"})
    assert bad.status_code == 400, bad.status_code
    print("OK: ack validation rejects bad key/status")


def check_ack_flow():
    before = nabd.STATUS_REV
    r = api.post("/api/alerts/ack",
                 json={"key": KEY, "status": "in_progress",
                       "note": "جاري الفحص", "name": "DOWN1"})
    body = r.get_json()
    assert r.status_code == 200 and body["ok"], body
    assert nabd.STATUS_REV > before, "bump_status لم يزد إصدار الحالة"
    alert = next(a for a in api.get("/api/alerts").get_json()["alerts"]
                 if a["key"] == KEY)
    assert alert["acked"] and alert["ack_status"] == "in_progress"
    assert alert["ack_note"] == "جاري الفحص", alert

    r = api.post("/api/alerts/ack", json={"key": KEY, "ack": False})
    assert r.get_json()["ok"], r.get_json()
    alert = next(a for a in api.get("/api/alerts").get_json()["alerts"]
                 if a["key"] == KEY)
    assert not alert["acked"], alert
    print("OK: ack, status/note persisted, then unack")


def check_stream():
    r = api.get("/api/stream", buffered=False)
    assert r.status_code == 200 and r.mimetype == "text/event-stream", r.mimetype
    chunks = []
    for chunk in r.response:
        chunks.append(chunk.decode() if isinstance(chunk, bytes) else chunk)
        # الخادم يرسل retry ثم id ثم event كقطع منفصلة؛ اقرأ حتى يصل الحدث
        if "event: status" in "".join(chunks) or len(chunks) >= 5:
            break
    r.close()
    text = "".join(chunks)
    assert "retry: 3000" in text and "event: status" in text, text
    print("OK: SSE emits retry + status event")


if __name__ == "__main__":
    check_list()
    check_ack_validation()
    check_ack_flow()
    check_stream()
    print("OK")
