import os
import subprocess
import sys
import time


def main():
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import nabd
    nabd.bootstrap()

    nabd.init_db()
    nabd.DEVS.update(nabd.load_devices())
    n = nabd.record_samples(force=True)
    print("samples written:", n)

    c = nabd.app.test_client()

    r = c.get("/api/status")
    j = r.get_json()
    print("status:", r.status_code, "devices", len(j["devices"]), "alerts", j.get("alerts"))

    r = c.get("/api/alerts")
    j = r.get_json()
    print("alerts:", r.status_code, "counts", j.get("counts"), "maint", len(j.get("maintenance") or []))

    r = c.get("/api/reports?range=24h")
    j = r.get_json()
    print("reports:", r.status_code, "summary", j.get("summary"))

    name = j["devices"][0]["name"] if j.get("devices") else "Router"
    r = c.get("/api/metrics/" + name + "?range=1h")
    j = r.get_json()
    print("metrics:", r.status_code, "points", len(j.get("series") or []), "summary", j.get("summary"))

    r = c.get("/api/reports/export?range=24h")
    print("export:", r.status_code, r.headers.get("Content-Type"), "bytes", len(r.data))

    r = c.post("/api/devices/%s/maintenance" % name, json={"minutes": 30})
    print("maint on:", r.status_code, r.get_json())
    r = c.get("/api/alerts")
    print("alerts after maint:", r.get_json()["counts"], "maint", r.get_json()["maintenance"])
    r = c.post("/api/devices/%s/maintenance" % name, json={"minutes": 0})
    print("maint off:", r.status_code, r.get_json().get("active"))

    r = c.get("/api/events?range=all&limit=10")
    j = r.get_json()
    assert r.status_code == 200 and "events" in j, (r.status_code, j)
    print("events:", r.status_code, "total", j["total"], "returned", len(j["events"]))
    r = c.get("/api/events?range=all&type=maintenance_on&name=" + name)
    j2 = r.get_json()
    assert r.status_code == 200 and all(e["type"] == "maintenance_on" for e in j2["events"]), j2
    print("events filter:", r.status_code, "matched", j2["total"])
    r = c.get("/api/events/export?range=all")
    assert r.status_code == 200 and "text/csv" in r.headers.get("Content-Type", ""), r.status_code
    print("events export:", r.status_code, "bytes", len(r.data))
    rep2 = c.get("/api/reports?range=24h").get_json()
    assert "maintenance" in rep2.get("summary", {}), rep2.get("summary")
    print("SLA maintenance excluded:", rep2["summary"].get("maintenance"), "seconds")
    assert nabd.maintenance_seconds(name, time.time() - 60, time.time()) >= 0

    now = time.time()
    nabd.set_maintenance(name, 60)
    # نُقدّم بداية النافذة ٣٠٠ ثانية حتى لا يعتمد الاختبار على سرعة المُشغّل:
    # التقرير يقرّب الثواني إلى خانة واحدة، وقد تصبح 0.0 إذا مرّ وقت قصير جداً.
    nabd.db_exec("UPDATE maintenance_log SET started=? WHERE name=? AND ended>?",
                 (now - 300, name, now))
    assert nabd.maintenance_seconds(name, now - 60, now + 1) > 0, \
        "نافذة الصيانة لم تُسجّل في السجل"
    rep3 = c.get("/api/reports?range=1h").get_json()
    assert rep3["summary"]["maintenance"] >= 50, rep3["summary"]
    print("SLA 1h maintenance window:", rep3["summary"]["maintenance"], "seconds")
    nabd.set_maintenance(name, 0)

    r = c.post("/api/alerts/ack", json={"key": "device:test"})
    print("ack:", r.status_code, r.get_json())
    r = c.post("/api/alerts/ack", json={"key": "device:test", "ack": False})
    print("unack:", r.status_code, r.get_json())

    r = c.get("/")
    print("page:", r.status_code, "bytes", len(r.data))

    r = c.get("/metrics")
    body = r.data.decode("utf-8", "replace")
    print("prom metrics:", r.status_code, "bytes", len(r.data))
    assert r.status_code == 200
    for needle in ("nabd_publisher_pending", "nabd_publisher_dropped_total",
                   "nabd_publisher_processed_total", "nabd_devices_up",
                   "nabd_devices_down", "nabd_alerts_active", "nabd_alerts_unacked"):
        assert needle in body, needle

    print("OK: metrics / reports / alerts / maintenance")


def test_metrics_smoke(tmp_path):
    """تشغيل تحقق metrics/reports/alerts كاختبار pytest معزول (بدون آثار جانبية وقت الجمع)."""
    # بيئة اختبار معزولة: لا نلمس nabd.db/ملفات المشروع الحية.
    (tmp_path / "config.yaml").write_text(
        "monitor:\n  ping_interval: 3600\n  fail_threshold: 99\n  probe_timeout_ms: 200\n  history_seconds: 60\n"
        "  db_file: nabd.db\n  events_retention_days: 7\n"
        "scan:\n  subnets: []\n  auto_minutes: 0\n"
        "discover:\n  auto_minutes: 0\n  router:\n    host: ''\n    user: ''\n    password: ''\n    port: 8728\n"
        "dashboard:\n  host: 127.0.0.1\n  port: 18090\n  password: ''\n  viewer_password: ''\n  operator_password: ''\n  basic_auth_enabled: false\n"
        "snmp:\n  enabled: false\nnotifications:\n  telegram:\n    enabled: false\n    token: ''\n    chat_ids: []\n  email:\n    enabled: false\n  webhook:\n    enabled: false\n    url: ''\nconfig_backup:\n  enabled: false\n",
        encoding="utf-8",
    )
    (tmp_path / "devices.csv").write_text(
        "name,ip,kind,group,parent,parent_port,agent,mac,snmp,profile,community,notes\n"
        "Router,127.0.0.1,router,Test,,,,,off,,,\n",
        encoding="utf-8",
    )
    (tmp_path / "backups").mkdir(exist_ok=True)
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["NABD_HOME"] = str(tmp_path)
    env.pop("NABD_DASH_PASSWORD", None)
    env.pop("NABD_VIEWER_PASSWORD", None)
    env.pop("NABD_OPERATOR_PASSWORD", None)
    proc = subprocess.run(
        [sys.executable, os.path.abspath(__file__)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    assert proc.returncode == 0, out[-4000:]
    assert "OK: metrics / reports / alerts / maintenance" in out


if __name__ == "__main__":
    main()
