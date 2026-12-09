#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests: backend.application — exactly four read-only pure use cases."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.application import (  # noqa: E402
    AnalyzeDevice,
    GetDeviceStatus,
    GetNetworkTopology,
    ListActiveAlerts,
)
from backend.core.diagnosis import diagnose  # noqa: E402


def sample_devices():
    return {
        "AP1": {
            "name": "AP1", "ip": "192.0.2.3", "kind": "wifi",
            "eff": "up", "raw": "up", "group": "G", "parent": "Switch1",
            "snmp_community": "private", "password": "nope",
        },
        "Switch1": {
            "name": "Switch1", "ip": "192.0.2.2", "kind": "switch",
            "eff": "down", "raw": "down", "parent": "", "group": "G",
        },
    }


def test_package_exports_exactly_four_use_cases():
    import backend.application as app
    assert app.__all__ == [
        "AnalyzeDevice", "GetDeviceStatus", "GetNetworkTopology", "ListActiveAlerts",
    ]
    assert len(app.__all__) == 4


def test_get_device_status():
    uc = GetDeviceStatus(sample_devices)
    out = uc.execute("AP1")
    assert out["ok"] is True
    assert out["device"]["name"] == "AP1"
    assert out["device"]["status"] == "up"
    assert out["device"]["parent"] == "Switch1"
    s = repr(out)
    assert "snmp_community" not in s
    assert "password" not in s
    assert "private" not in s

    assert uc.execute("missing")["ok"] is False
    assert uc.execute("")["ok"] is False


def test_get_network_topology():
    out = GetNetworkTopology(sample_devices).execute()
    assert out["ok"] is True
    assert out["devices_total"] == 2
    assert {"from": "AP1", "to": "Switch1", "port": ""} in out["edges"]
    assert out["orphaned_parents"] == []  # Switch1 exists
    assert "snmp_community" not in repr(out)


def test_get_network_topology_orphaned_parent():
    def devices():
        return {"AP1": {"name": "AP1", "ip": "192.0.2.3", "kind": "wifi", "parent": "Missing"}}
    out = GetNetworkTopology(devices).execute()
    assert out["orphaned_parents"] == ["Missing"]


def test_list_active_alerts():
    def alerts():
        return [
            {"name": "AP1", "kind": "device", "status": "down",
             "cause": "x", "password": "nope", "snmp_community": "nope"},
            {"name": "Switch1", "kind": "device", "status": "down"},
        ]

    out = ListActiveAlerts(alerts).execute()
    assert out["ok"] is True
    assert out["count"] == 2
    assert len(out["alerts"]) == 2
    s = repr(out)
    assert "password" not in s
    assert "snmp_community" not in s
    assert "nope" not in s


def test_analyze_device_uses_injected_pure_diagnose():
    out = AnalyzeDevice(sample_devices, diagnose).execute("AP1")
    assert out["ok"] is True
    assert out["name"] == "AP1"
    d = out["diagnosis"]
    assert d["code"] == "upstream"
    assert d["confidence"] == "مرتفعة"
    assert any("Switch1" in e for e in d["evidence"])
    assert d["affected"] == [] or isinstance(d["affected"], list)

    assert AnalyzeDevice(sample_devices, diagnose).execute("missing")["ok"] is False


def test_no_flask_db_snmp_imports_in_application_layer():
    source = (ROOT / "backend" / "application" / "use_cases.py").read_text(encoding="utf-8")
    forbidden = ["from flask", "import flask", "import sqlite3", "from db", "import db",
                 "SNMPClient", "librouteros", "smtplib", "requests"]
    for token in forbidden:
        assert token not in source
