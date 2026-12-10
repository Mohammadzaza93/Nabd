#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار خدمة التنبيهات المستخرجة في ``backend/services/alerts.py``.

تتحقق من أن حساب التنبيهات النشطة ما زال ينتج نفس الحالات بعد نقله من
``nabd.py``: السقوط، استثناء الصيانة، الإقرار، وتجاوز عتبات SNMP.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.services.alerts import AlertService  # noqa: E402


def build_service(devices, *, snmp_states=None, acks=None, causes=None,
                  maintenance=None, snmp=None):
    acks = acks or []
    causes = causes or []
    maintenance = maintenance or {}

    def db_exec(sql, args=()):
        if "alert_acks" in sql:
            return acks
        if "incidents" in sql:
            return causes
        return []

    return AlertService(
        db_exec=db_exec,
        devices_snapshot=lambda: [dict(d) for d in devices],
        get_snmp=lambda: snmp or {},
        snmp_lock=__import__("threading").Lock(),
        get_snmp_state=lambda: snmp_states or {},
        maintenance_map=lambda: dict(maintenance),
        as_int=lambda value, default, low=1: int(value) if value is not None else default,
        as_range=lambda value, default, low, high: float(value) if value is not None else default,
        dev_limit=lambda dev, key, default: dev.get(key, default),
    )


def test_down_device_is_critical_and_cause_is_included():
    device = {"name": "R1", "ip": "192.0.2.1", "group": "core",
              "eff": "down", "since": 100.0, "down_at": 100.0}
    service = build_service([device], causes=[("R1", "انقطاع الكهرباء")])
    report = service.active_alerts()
    assert report["counts"]["total"] == 1
    alert = report["alerts"][0]
    assert alert["severity"] == "critical"
    assert alert["type"] == "device_down"
    assert "انقطاع الكهرباء" in alert["detail"]


def test_maintenance_hides_alerts():
    device = {"name": "R1", "ip": "192.0.2.1", "group": "core",
              "eff": "down", "since": 100.0}
    service = build_service([device], maintenance={"R1": 999.0})
    report = service.active_alerts()
    assert report["alerts"] == []
    assert report["maintenance"] == [{"name": "R1", "until": 999.0}]


def test_ack_is_reflected_and_high_cpu_warns():
    device = {"name": "SW1", "ip": "192.0.2.2", "group": "access",
              "eff": "up", "since": 50.0}
    states = {"SW1": {"ok": True, "at": 90.0, "cpu": 95, "mem_pct": 10,
                      "interfaces": [], "sfp": [], "sensors": []}}
    acks = [("cpu:SW1", "acknowledged", "تم", 80.0, 85.0, "SW1")]
    service = build_service([device], snmp_states=states, acks=acks,
                            snmp={"cpu_warn": 85, "mem_warn": 85})
    report = service.active_alerts()
    alerts = report["alerts"]
    assert [a["type"] for a in alerts] == ["high_cpu"]
    assert alerts[0]["acked"] is True
    assert alerts[0]["ack_note"] == "تم"
    assert report["counts"]["unacked"] == 0
