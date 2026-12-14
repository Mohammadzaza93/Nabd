#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار قراءة المتصلين بنقاط الوصول وتتبع اتصالهم ومغادرتهم."""
import importlib.util
import os
import pathlib
import sys
import tempfile
import time

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-clients-"))
os.environ["NABD_HOME"] = str(TMP)
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "c.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = True
cfg["metrics"]["enabled"] = False
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text(
    "name,ip,kind,parent\n"
    "AP1,192.0.2.3,wifi,\n"
    "AP2,192.0.2.4,ap,\n"
    "PRN,192.0.2.50,printer,AP1\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_clients_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_clients_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()


class FakeSNMP:
    """جدول تسجيل مايكروتك: العمود 1 غير مقروء فيُستخرج MAC من الفهرس."""

    def walk(self, base, max_rows=5000, bulk=True):
        idx = "170.187.204.221.238.1.5"   # aa:bb:cc:dd:ee:01 ثم رقم المنفذ
        table = nabd.MT_WL_RTAB
        values = {"3": -60, "8": 144000000, "9": 72000000, "11": 360000}
        for col, value in values.items():
            if base == f"{table}.{col}":
                return {f"{base}.{idx}": value}
        if base == nabd.ARP_PHYS:
            return {f"{base}.2.192.0.2.77": "aa:bb:cc:dd:ee:01"}
        return {}


def check_parsing():
    assert nabd.norm_mac("AA-BB-CC-DD-EE-01") == "aa:bb:cc:dd:ee:01"
    assert nabd.norm_mac("ABCDEF") == "41:42:43:44:45:46"
    [c] = nabd._read_wifi(FakeSNMP(), "mikrotik")
    assert c["mac"] == "aa:bb:cc:dd:ee:01", c
    assert (c["signal"], c["tx_rate"], c["rx_rate"], c["uptime"]) == (-60, 144.0, 72.0, 3600), c
    assert nabd._read_arp(FakeSNMP()) == {"aa:bb:cc:dd:ee:01": "192.0.2.77"}


def wl(mac, signal=-60):
    return {"kind": "client", "mac": mac, "name": "", "ssid": "office", "signal": signal}


def poll(ap, clients, arp=None):
    now = time.time()
    nabd.SNMP_STATE[ap] = {"ok": True, "at": now, "arp": arp or {}}
    nabd.track_wifi(ap, clients, arp or {}, now)


def view():
    data = nabd.app.test_client().get("/api/clients").get_json()
    assert data["ok"], data
    return {a["name"]: a for a in data["aps"]}


def statuses(aps, ap):
    return {c["mac"] or c["name"]: c["status"] for c in aps[ap]["clients"]}


def check_tracking():
    nabd.init_db()
    nabd.DEVS.update(nabd.load_devices())
    for d in nabd.DEVS.values():
        d.update(eff="up", raw="up", since=time.time())
    a, b = "aa:bb:cc:dd:ee:01", "10:22:33:44:55:66"
    poll("AP1", [wl(a), wl(b, -82)], {a: "192.0.2.77"})
    aps = view()
    assert statuses(aps, "AP1") == {a: "connected", b: "weak", "PRN": "connected"}, aps
    first = next(c for c in aps["AP1"]["clients"] if c["mac"] == a)
    assert first["ip"] == "192.0.2.77" and first["random_mac"] and first["ssid"] == "office"
    assert first["source"] == "snmp", first

    # غياب قراءة واحدة لا يكفي، وقراءتان تعني أنه غادر مع بقاء بياناته
    poll("AP1", [wl(b)])
    assert statuses(view(), "AP1")[a] == "connected"
    poll("AP1", [wl(b)])
    gone = next(c for c in view()["AP1"]["clients"] if c["mac"] == a)
    assert gone["status"] == "left" and gone["ip"] == "192.0.2.77", gone

    # انتقاله إلى نقطة أخرى يخفي سجله القديم
    poll("AP2", [wl(a)])
    aps = view()
    assert a not in statuses(aps, "AP1") and statuses(aps, "AP2")[a] == "connected"

    # النقطة المتوقفة: لا نزعم أن عملاءها متصلون ولا أنهم غادروا
    nabd.DEVS["AP1"].update(eff="down")
    aps = view()
    assert statuses(aps, "AP1")[b] == "unknown" and aps["AP1"]["note"]


def check_alerts():
    sent = []
    nabd.notify = lambda text, kind=None: sent.append((kind, text))
    nabd.db_exec("DELETE FROM wifi_clients")
    nabd.db_exec("DELETE FROM known_macs")
    nabd.DEVS["AP1"].update(eff="up")
    first, second = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    poll("AP1", [wl(first)])
    assert not sent, "أول قراءة خط أساس"
    poll("AP1", [wl(first), wl(second)])
    assert [k for k, _ in sent] == ["new_client"] and second in sent[0][1], sent
    poll("AP1", [wl(first), wl(second)])
    poll("AP2", [wl(second)])
    assert len(sent) == 1, "لا يتكرر ولا ينبّه عن التنقل"
    assert nabd.db_exec("SELECT COUNT(*) FROM events WHERE etype='new_client'")[0][0] == 1

    api = nabd.app.test_client()
    row = lambda: next(c for a in view().values() for c in a["clients"] if c["mac"] == second)
    assert not row()["known"]
    r = api.post("/api/clients/label", json={"mac": second.upper(), "label": "  هاتف   سامي "})
    assert r.get_json()["ok"], r.get_json()
    assert row()["name"] == "هاتف سامي" and row()["known"]
    assert api.post("/api/clients/label", json={"mac": "zz"}).status_code == 400
    assert api.post("/api/clients/label", json={"all": True}).get_json()["ok"]
    assert all(c["known"] for a in view().values() for c in a["clients"])


def check_page():
    page = nabd.app.test_client().get("/").get_data(as_text=True)
    assert 'data-view="clients"' in page and "المتصلون بنقاط الوصول" in page


def check_discover_missing_diagnostic():
    saved = dict(nabd._DR)
    try:
        nabd._DR.update(host="", user="", password="")
        missing = nabd._discover_missing()
        assert missing == ["host", "user", "password"], missing
        nabd._DR.update(host="192.0.2.1", user="a", password="PUT_X")
        missing = nabd._discover_missing()
        assert missing == ["PUT_placeholder"], missing
        nabd._DR.update(password="ok")
        assert nabd._discover_missing() == []
    finally:
        nabd._DR.clear()
        nabd._DR.update(saved)


def check_parent_only_fallback_and_note():
    """AP بلا عملاء SNMP لكن مع parent: تظهر child + source، ولا تحذير '0'."""
    nabd.init_db()
    nabd.db_exec("DELETE FROM wifi_clients")
    nabd.db_exec("DELETE FROM known_macs")
    nabd.DEVS["AP1"].update(eff="up", raw="up")
    nabd.DEVS["PRN"].update(eff="up", raw="up", parent="AP1")
    nabd.SNMP_STATE["AP1"] = {"ok": True, "at": time.time(), "error": "", "vendor": "generic"}

    aps = view()
    ap1 = aps["AP1"]
    children = [c for c in ap1["clients"] if c["name"] == "PRN"]
    assert children, ap1
    child = children[0]
    assert child["source"] == "parent", child
    assert child["link"] == "child", child
    assert ap1["clients"], ap1
    assert ap1["note"] == "", ap1["note"]
    assert not any(c["link"] == "wireless" for c in ap1["clients"]), ap1


if __name__ == "__main__":
    check_parsing()
    check_tracking()
    check_alerts()
    check_page()
    check_discover_missing_diagnostic()
    check_parent_only_fallback_and_note()
    print("OK")
