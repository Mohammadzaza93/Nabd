#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار مسار البنية التحتية بعد نقله إلى Blueprint مستقل."""
import importlib.util
import os
import pathlib
import sys
import tempfile
import time

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-infra-api-"))
os.environ["NABD_HOME"] = str(TMP)
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "i.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"]["password"] = ""
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text(
    "name,ip,kind,group,parent,parent_port\n"
    "SW1,192.0.2.10,switch,core,,\n"
    "AP1,192.0.2.11,wifi,edge,SW1,Gi0/1\n"
    "R1,192.0.2.12,router,core,,\n"
    "PC1,192.0.2.50,pc,edge,SW1,Gi0/2\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_infra_api_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_infra_api_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()
nabd.init_db()
nabd.DEVS.update(nabd.load_devices())
for d in nabd.DEVS.values():
    d.update(eff="up", raw="up", rtt=1.5, since=time.time())

now = time.time()
nabd.SNMP_STATE["SW1"] = {
    "ok": True, "at": now, "cpu": 12, "mem": {"pct": 40}, "temp": 51,
    "sys": {"uptime_seconds": 1000}, "total": {"in_bps": 10, "out_bps": 20},
    "interfaces": [
        {"name": "Gi0/1", "alias": "uplink", "oper": 1, "admin": 1,
         "speed": 1000, "in_errors": 1, "out_errors": 2},
        {"name": "Gi0/2", "oper": 2, "admin": 2, "speed": 1000},
    ],
    "wifi": [
        {"kind": "client", "name": "phone", "mac": "aa:bb:cc:dd:ee:01",
         "signal": -80, "ssid": "office"},
        {"kind": "client", "name": "tv", "mac": "aa:bb:cc:dd:ee:02",
         "signal": -60, "ssid": "office"},
    ],
}

api = nabd.app.test_client()
r = api.get("/api/infra")
assert r.status_code == 200
data = r.get_json()
assert data["ok"] and data["snmp_enabled"] is False, data
by_name = {d["name"]: d for d in data["devices"]}
assert set(by_name) == {"SW1", "AP1", "R1"}, by_name
assert by_name["SW1"]["type"] == "switch"
assert by_name["AP1"]["type"] == "ap"
assert by_name["R1"]["type"] == "router"

sw = by_name["SW1"]
assert sw["snmp_ok"] and sw["cpu"] == 12 and sw["mem"] == 40 and sw["temp"] == 51
assert sw["uptime"] == 1000 and sw["traffic"] == {"in_bps": 10, "out_bps": 20}
assert sw["weak_clients"] == 1 and sw["avg_signal"] == -70, sw
port1 = next(p for p in sw["ports"] if p["name"] == "Gi0/1")
port2 = next(p for p in sw["ports"] if p["name"] == "Gi0/2")
assert port1["up"] and port1["devices"] == ["AP1"] and port1["errors"] == 3, port1
assert port2["disabled"] and not port2["up"], port2
assert {c["name"] for c in sw["clients"]} == {"phone", "tv"}
assert {c["name"] for c in sw["children"]} == {"AP1", "PC1"}
print("OK: /api/infra fields, ports, clients and children")
print("OK")
