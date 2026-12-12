from backend.services.alerts import AlertService


def test_root_cause_suppresses_child_alerts_and_marks_parent():
    devices = {
        "core": {"name": "core", "ip": "10.0.0.1", "kind": "switch", "group": "core",
                 "parent": "", "eff": "down", "raw": "down", "since": 100.0, "down_at": 100.0, "rtt": None},
        "cam1": {"name": "cam1", "ip": "10.0.0.2", "kind": "camera", "group": "cam",
                 "parent": "core", "eff": "unreachable", "raw": "down", "since": 100.0, "down_at": 100.0, "rtt": None},
        "cam2": {"name": "cam2", "ip": "10.0.0.3", "kind": "camera", "group": "cam",
                 "parent": "core", "eff": "unreachable", "raw": "down", "since": 100.0, "down_at": 100.0, "rtt": None},
        "up1": {"name": "up1", "ip": "10.0.0.4", "kind": "server", "group": "srv",
                "parent": "", "eff": "up", "raw": "up", "since": 90.0, "rtt": 2.0},
    }
    svc = AlertService(
        db_exec=lambda *a, **k: [],
        devices_snapshot=lambda: devices,
        get_snmp=lambda: {},
        snmp_lock=__import__("threading").RLock(),
        get_snmp_state=lambda: {},
        maintenance_map=lambda: {},
        as_int=lambda v, d, m=0: int(v),
        as_range=lambda v, d, lo, hi: float(v),
        dev_limit=lambda d, k, g: g,
    )
    out = svc.active_alerts()
    alerts = out["alerts"]
    keys = {a["key"] for a in alerts}
    assert "device:core" in keys
    assert "unreachable:cam1" not in keys
    assert "unreachable:cam2" not in keys
    parent = [a for a in alerts if a["key"] == "device:core"][0]
    assert "عزل 2 جهاز تابع" in parent["message"]
    assert "عزل 2 جهاز تابع" in parent["detail"]
