#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests: backend.api.insights — the four use cases wired behind read-only routes."""
import sys
from pathlib import Path

from flask import Flask

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.api.insights import register  # noqa: E402

DEVICES = {
    "AP1": {
        "name": "AP1", "ip": "192.0.2.3", "kind": "wifi", "eff": "up",
        "raw": "up", "group": "G", "parent": "Switch1", "parent_port": "Gi1",
        "snmp_community": "private", "password": "nope",
    },
    "Switch1": {
        "name": "Switch1", "ip": "192.0.2.2", "kind": "switch",
        "eff": "down", "raw": "down", "group": "G", "parent": "",
    },
}
ALERTS = [
    {"name": "Switch1", "severity": "critical", "type": "device_down",
     "password": "nope", "snmp_community": "private"},
]


def fake_diagnose(name, devs, last_snmp=None, tcp_open=None, parent_snmp=None):
    return {"code": "upstream", "confidence": "مرتفعة",
            "evidence": ["parent Switch1 down"], "affected": []}


def make_app():
    app = Flask("insights-test")
    app.json.ensure_ascii = False
    register(app, devices_snapshot=lambda: DEVICES,
             alerts_snapshot=lambda: ALERTS, diagnose=fake_diagnose)
    return app


def test_device_status_route():
    client = make_app().test_client()
    r = client.get("/api/insights/device/AP1")
    assert r.status_code == 200
    body = r.get_json()
    assert body["ok"] is True
    assert body["device"]["name"] == "AP1"
    assert body["device"]["status"] == "up"
    assert "private" not in repr(body)
    assert "nope" not in repr(body)


def test_device_status_unknown_is_404():
    client = make_app().test_client()
    r = client.get("/api/insights/device/MISSING")
    assert r.status_code == 404
    assert r.get_json()["ok"] is False


def test_topology_route():
    client = make_app().test_client()
    r = client.get("/api/insights/topology")
    assert r.status_code == 200
    body = r.get_json()
    assert body["ok"] is True
    assert body["devices_total"] == 2
    assert {"from": "AP1", "to": "Switch1", "port": "Gi1"} in body["edges"]
    assert body["orphaned_parents"] == []


def test_alerts_route_sanitizes():
    client = make_app().test_client()
    r = client.get("/api/insights/alerts")
    assert r.status_code == 200
    body = r.get_json()
    assert body["ok"] is True
    assert body["count"] == 1
    assert "private" not in repr(body)
    assert "nope" not in repr(body)


def test_analyze_route():
    client = make_app().test_client()
    r = client.get("/api/insights/analyze/AP1")
    assert r.status_code == 200
    body = r.get_json()
    assert body["ok"] is True
    assert body["name"] == "AP1"
    assert body["diagnosis"]["code"] == "upstream"


def test_all_insights_routes_are_get_only():
    app = make_app()
    rules = {str(r): (r.methods - {"HEAD", "OPTIONS"}) for r in app.url_map.iter_rules()}
    for rule in ("/api/insights/device/<name>", "/api/insights/topology",
                 "/api/insights/alerts", "/api/insights/analyze/<name>"):
        assert rules[rule] == {"GET"}, rule


if __name__ == "__main__":
    print("Run with: python -m pytest tests/test_insights_api.py")
