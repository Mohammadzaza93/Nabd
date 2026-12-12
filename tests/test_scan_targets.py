import importlib.util
import os
import pathlib
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load_nabd(tmp_name="nabd-scan-"):
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=tmp_name))
    os.environ["NABD_HOME"] = str(tmp)
    cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    cfg["database"] = {"driver": "sqlite", "sqlite_path": "s.db",
                       "backup": {"dir": "backups", "enabled": False}}
    cfg["snmp"]["enabled"] = False
    cfg["metrics"]["enabled"] = False
    cfg["dashboard"]["password"] = ""
    (tmp / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    (tmp / "devices.csv").write_text("name,ip,kind\n", encoding="utf-8")
    name = "nabd_scan_" + tmp.name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, ROOT / "nabd.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_normalize_scan_target_accepts_cidr_and_legacy():
    nabd = _load_nabd()
    label, ips = nabd._normalize_scan_target("172.25.10.0/24")
    assert label == "172.25.10.0/24"
    assert len(ips) == 254
    assert ips[0] == "172.25.10.1"
    assert ips[-1] == "172.25.10.254"

    label2, ips2 = nabd._normalize_scan_target("192.168.1")
    assert label2 == "192.168.1.0/24"
    assert len(ips2) == 254

    label3, ips3 = nabd._normalize_scan_target("bad")
    assert label3 is None and ips3 == []


def test_find_network_hosts_marks_new_devices_and_guesses_kind():
    nabd = _load_nabd()
    nabd.SCAN["subnets"] = ["10.0.0.0/30"]
    nabd.ping = lambda ip: (True, 1.2)
    nabd.tcp_open = lambda ip, port, timeout=0.6: port in {80, 554}
    nabd._arp_table = lambda: {"10.0.0.1": "c4:2f:90:00:00:01"}
    nabd._snmp_identity = lambda ip, timeout=1.0: ("", "")
    results = nabd.find_network_hosts()
    by_ip = {r["ip"]: r for r in results}
    assert "10.0.0.1" in by_ip
    r = by_ip["10.0.0.1"]
    assert r["known"] is False
    assert r["mac"] == "c4:2f:90:00:00:01"
    assert r["kind"] == "camera"  # MAC vendor hint
    assert "MAC" in r["reason"] or r["vendor"]

    # known device should be marked known
    nabd.DEVS["CAM-0-1"] = {"name": "CAM-0-1", "ip": "10.0.0.1", "kind": "camera",
                            "group": "الكاميرات", "parent": ""}
    results2 = nabd.find_network_hosts()
    by_ip2 = {r["ip"]: r for r in results2}
    assert by_ip2["10.0.0.1"]["known"] is True
