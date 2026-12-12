import importlib.util
import os
import pathlib
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load(tmp_name="nabd-sec-"):
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=tmp_name))
    os.environ["NABD_HOME"] = str(tmp)
    cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    cfg["database"] = {"driver": "sqlite", "sqlite_path": "s.db",
                       "backup": {"dir": "backups", "enabled": False}}
    cfg["snmp"]["enabled"] = False
    cfg["metrics"]["enabled"] = False
    cfg["dashboard"]["password"] = ""
    cfg["security"] = {"enabled": True, "sensitive_subnets": ["10.0.0.0/24"],
                       "ignore_macs": [], "alert_new_mac": True,
                       "alert_ip_conflict": True, "cooldown_minutes": 30}
    (tmp / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    (tmp / "devices.csv").write_text("name,ip,kind\nGW,10.0.0.1,router\n", encoding="utf-8")
    name = "nabd_sec_" + tmp.name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, ROOT / "nabd.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    mod.bootstrap()
    mod.init_db()
    mod.DEVS.update(mod.load_devices())
    return mod


def test_ip_conflict_and_new_mac(monkeypatch=None):
    nabd = _load()
    # router ARP shows same IP with two MACs, and a new MAC in sensitive range
    nabd.DISC_ON = True
    nabd.DISC = {"router": {}}

    class FakeDiscover:
        @staticmethod
        def fetch(cfg):
            return {
                "arp": [
                    {"address": "10.0.0.50", "mac-address": "AA:BB:CC:00:00:01"},
                    {"address": "10.0.0.50", "mac-address": "AA:BB:CC:00:00:02"},
                    {"address": "10.0.0.99", "mac-address": "AA:BB:CC:00:00:99"},
                ],
                "leases": [],
            }

    # patch module import used inside function
    sys.modules["discover"] = FakeDiscover
    nabd._arp_table = lambda: {}
    nabd.notify = lambda *a, **k: None
    findings = nabd.check_network_security(force=True)
    kinds = {(f["type"], f["ip"]) for f in findings}
    assert ("ip_conflict", "10.0.0.50") in kinds
    assert ("new_mac", "10.0.0.99") in kinds

    # known mac should suppress new_mac
    nabd.db_exec("INSERT INTO known_macs(mac,label,known,first_seen) VALUES (?,?,1,?)",
                 ("aa:bb:cc:00:00:99", "ok", 1.0))
    nabd.SECURITY_STATE["new_macs"] = {}
    findings2 = nabd.check_network_security(force=True)
    kinds2 = {(f["type"], f["ip"]) for f in findings2}
    assert ("new_mac", "10.0.0.99") not in kinds2
    assert ("ip_conflict", "10.0.0.50") in kinds2
