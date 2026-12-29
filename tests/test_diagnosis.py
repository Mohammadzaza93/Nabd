#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار تشخيص الانقطاعات وسجلها وصفحة السويتشات والبحث في السجل."""
import importlib.util
import os
import pathlib
import shutil
import sys
import tempfile
import time

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-diag-"))
os.environ["NABD_HOME"] = str(TMP)
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "d.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text(
    "name,ip,kind,parent,parent_port\n"
    "R1,192.0.2.1,router,,\n"
    "SW1,192.0.2.2,switch,R1,\n"
    "AP1,192.0.2.3,wifi,SW1,ether3\n"
    "CAM1,192.0.2.4,camera,SW1,\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_diag_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_diag_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()

from backend.core.diagnosis import diagnose  # noqa: E402
from collector.probes.base import ProbeResult  # noqa: E402


def devs(**raw):
    base = {"R1": ("", "router"), "SW1": ("R1", "switch"), "AP1": ("SW1", "wifi"),
            "CAM1": ("SW1", "camera")}
    return {n: {"parent": p, "kind": k, "group": "g" + n, "raw": raw.get(n, "up"),
                "parent_port": "ether3" if n == "AP1" else ""}
            for n, (p, k) in base.items()}


def port(**kw):
    return {"interfaces": [dict({"name": "ether3", "admin": 1, "oper": 1, "alias": ""}, **kw)]}


def check_rules():
    d = devs(SW1="down", AP1="down", CAM1="down")
    assert diagnose("AP1", d)["code"] == "upstream"
    top = diagnose("SW1", d)
    assert top["code"] != "upstream" and top["affected"] == ["AP1", "CAM1"], top
    d = devs(AP1="down")
    assert diagnose("AP1", d, port(oper=2))["code"] == "link_down"
    assert diagnose("AP1", d, port(admin=2, oper=2))["code"] == "port_disabled"
    assert diagnose("AP1", d, port())["code"] == "device_hang"
    assert diagnose("AP1", d, tcp_open=80)["code"] == "icmp_only"
    assert diagnose("AP1", d)["code"] == "no_response"
    d["AP1"]["parent_port"] = ""
    assert diagnose("AP1", d, port(oper=2, alias="to AP1"))["code"] == "link_down"
    assert diagnose("AP1", d, port(oper=2, alias="to AP10"))["code"] == "no_response"
    assert diagnose("AP1", devs(AP1="down", CAM1="down"))["code"] == "segment"
    print("OK: diagnosis rules")


class FakeScheduler:
    dead = set()

    def __init__(self, *a, **k):
        pass

    def run(self, targets):
        return [(n, ProbeResult.failure(n) if n in self.dead
                 else ProbeResult(n, "up", 1.0)) for n, _ in
                [(x, None) for x in nabd.DEVS]]


class Inline:
    def __init__(self, target, args=(), daemon=None):
        self.run = lambda: target(*args)

    def start(self):
        self.run()


def check_flow():
    nabd.init_db()
    nabd.DEVS.update(nabd.load_devices())
    nabd.ProbeScheduler = FakeScheduler
    nabd.tcp_alive = lambda ip: None
    sent = []
    nabd.notify = lambda text, kind=None: sent.append(text)
    real_thread = nabd.threading.Thread
    nabd.threading.Thread = Inline
    client = nabd.app.test_client()

    def incidents(**q):
        return client.get("/api/incidents", query_string=q).get_json()["incidents"]

    try:
        nabd.cycle()
        assert incidents() == []
        FakeScheduler.dead = {"SW1", "AP1", "CAM1"}
        for _ in range(nabd.THRESH + 1):
            nabd.cycle()
    finally:
        nabd.threading.Thread = real_thread
    rows = {r["name"]: r for r in incidents(state="open")}
    assert set(rows) == {"SW1", "AP1", "CAM1"}, rows
    assert rows["AP1"]["details"]["code"] == "upstream" and "SW1" in rows["AP1"]["cause"]
    assert rows["SW1"]["details"]["affected"] == ["AP1", "CAM1"]
    assert any("تشخيص SW1" in t for t in sent) and not any("تشخيص AP1" in t for t in sent)
    assert len(incidents(q="cam")) == 1 and incidents(kind="port") == []
    shown = {d["name"]: d for d in client.get("/api/status").get_json()["devices"]}
    assert "SW1" in shown["AP1"]["reason"] and "السبب المرجّح" in shown["SW1"]["reason"]
    page = client.get("/").get_data(as_text=True)
    assert "???" not in page and "إجمالي الأجهزة" in page and "مسح الفلاتر" in page
    print("OK: outage opens incidents with cause")

    FakeScheduler.dead = set()
    nabd.cycle()
    # نجاح واحد عودة معلّقة (منع التذبذب)؛ الثاني يغلق الحوادث
    assert len(incidents(state="open")) == 3
    nabd.cycle()
    assert incidents(state="open") == [] and len(incidents(state="closed")) == 3
    print("OK: recovery closes incidents")

    now = time.time()
    sw = dict(nabd.DEVS["SW1"])
    before = {"sys": {"uptime_seconds": 90000},
              "interfaces": [{"name": "ether3", "oper": 1, "admin": 1, "speed": 100}]}
    down = [{"name": "ether3", "oper": 2, "admin": 1, "alias": ""}]
    nabd.track_snmp_changes(sw, before, 90060, down, now)
    got = incidents(kind="port")
    assert len(got) == 1 and got[0]["details"]["affected"] == ["AP1"], got
    nabd.track_snmp_changes(sw, {"sys": {"uptime_seconds": 90060}, "interfaces": down},
                            30, before["interfaces"], now + 60)
    assert incidents(kind="port")[0]["ended"] and len(incidents(kind="reboot")) == 1
    assert "أعيد تشغيل" in [r for r in incidents() if r["name"] == "SW1"
                            and r["kind"] == "device"][0]["details"]["after_return"]
    print("OK: port outage and reboot detection")

    for q in ("sw1", "سقوط", "إعادة"):
        found = client.get("/api/events", query_string={"q": q}).get_json()["events"]
        assert found, q
    print("OK: event search is case-insensitive and understands Arabic")

    nabd.SNMP_STATE["AP1"] = {"ok": True, "at": now, "interfaces": [], "wifi": [
        {"kind": "client", "mac": "aa", "signal": -80}, {"kind": "radio", "name": "r"}]}
    nabd.SNMP_STATE["SW1"] = {"ok": True, "at": now,
                              "interfaces": [{"name": "ether3", "oper": 2, "admin": 1}]}
    infra = {d["name"]: d for d in client.get("/api/infra").get_json()["devices"]}
    assert set(infra) == {"R1", "SW1", "AP1"}
    assert len(infra["AP1"]["clients"]) == 1 and infra["AP1"]["weak_clients"] == 1
    assert infra["SW1"]["ports"][0]["devices"] == ["AP1"]
    print("OK: switches / access points view")


try:
    check_rules()
    check_flow()
finally:
    shutil.rmtree(TMP, ignore_errors=True)
