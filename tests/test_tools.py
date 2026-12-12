#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات الأدوات السريعة: Traceroute، المنافذ، وإعادة التشغيل عن بُعد."""
import sys
import threading
import time
from pathlib import Path

import pytest
from flask import Flask, g, request

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.api.tools import register  # noqa: E402
from backend.services import tools as svc  # noqa: E402


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch):
    svc.reset_reboot_state()
    for key in ("NABD_REBOOT_ENABLED", "NABD_REBOOT_SNMP_COMMUNITY",
                "NABD_REBOOT_SNMP_OID", "NABD_REBOOT_SSH_USER",
                "NABD_REBOOT_SSH_PASSWORD", "NABD_REBOOT_SSH_COMMAND",
                "NABD_REBOOT_SSH_PORT"):
        monkeypatch.delenv(key, raising=False)


def _app(role="admin", cfg=None, password="secret"):
    app = Flask(__name__)
    app.config["TESTING"] = True
    devices = {"r1": {"name": "r1", "ip": "10.0.0.1", "kind": "mikrotik"}}

    @app.before_request
    def _role():
        g.role = request.headers.get("X-Role", role)

    register(
        app, devices=devices, lock=threading.Lock(),
        write_guard=lambda: None,
        config_snapshot=lambda: cfg or {"remote_reboot": {"enabled": False}},
        get_dash_pw=lambda: password,
        log=lambda *_a, **_k: None,
    )
    return app


def _client(role="admin", cfg=None, password="secret"):
    return _app(role=role, cfg=cfg, password=password).test_client()


def test_parse_traceroute_windows():
    text = """
Tracing route to 8.8.8.8 over a maximum of 20 hops
  1     1 ms     1 ms     1 ms  192.168.1.1
  2     *        *        *     Request timed out.
  3     8 ms     7 ms     9 ms  10.10.0.1
"""
    hops = svc.parse_traceroute(text)
    assert [h["hop"] for h in hops] == [1, 2, 3]
    assert hops[0]["ip"] == "192.168.1.1"
    assert hops[0]["rtt_ms"] == 1.0
    assert hops[1]["timeout"] is True and hops[1]["ip"] is None
    assert hops[2]["rtt_ms"] == 7.0


def test_parse_traceroute_unix():
    text = """
traceroute to 1.1.1.1 (1.1.1.1), 20 hops max
 1  192.168.1.1  0.456 ms  0.512 ms
 2  * * *
 3  1.1.1.1  12.340 ms  11.900 ms
"""
    hops = svc.parse_traceroute(text)
    assert hops[0]["ip"] == "192.168.1.1"
    assert hops[1]["timeout"] is True
    assert hops[2]["ip"] == "1.1.1.1"
    assert hops[2]["rtt_ms"] == 11.9


def test_valid_target_ip_rejects_injection_and_ipv6():
    assert svc.valid_target_ip("10.0.0.1") == "10.0.0.1"
    assert svc.valid_target_ip("10.0.0.1; rm -rf /") is None
    assert svc.valid_target_ip("999.1.1.1") is None
    assert svc.valid_target_ip("::1") is None


def test_traceroute_endpoint_targets_inventory_only(monkeypatch):
    monkeypatch.setattr(svc, "traceroute", lambda ip: {
        "target": ip, "hops": [{"hop": 1, "ip": ip, "rtt_ms": 1.0, "timeout": False}],
        "reached": True, "stopped_at": None, "exit_code": 0, "elapsed_ms": 5,
    })
    c = _client()
    r = c.post("/api/tools/traceroute", json={"name": "r1"})
    assert r.status_code == 200
    assert r.get_json()["hops"][0]["ip"] == "10.0.0.1"
    r = c.post("/api/tools/traceroute", json={"name": "unknown"})
    assert r.status_code == 404
    r = c.post("/api/tools/traceroute", json={"name": "r1", "ip": "1.2.3.4"})
    assert r.status_code == 200  # العنوان يُؤخذ من الجرد لا من الطلب


def test_ports_endpoint_returns_open_and_closed(monkeypatch):
    monkeypatch.setattr(svc, "probe_ports", lambda ip: {
        "target": ip,
        "ports": [{"port": 80, "service": "HTTP", "open": True, "ms": 1.0},
                  {"port": 22, "service": "SSH", "open": False, "ms": 1.0}],
        "open": [80],
    })
    j = _client().post("/api/tools/ports", json={"name": "r1"}).get_json()
    assert j["ok"] is True and j["open"] == [80]
    assert {p["port"] for p in j["ports"]} == {80, 22}
    assert any(p["open"] is False for p in j["ports"])


def _reboot_cfg(enabled=True):
    return {"remote_reboot": {
        "enabled": enabled, "methods": ["snmp", "ssh"], "cooldown_seconds": 120,
        "snmp": {"community": "write-secret", "oid": "1.3.6.1.4.1.14988.1.1.7.1.0",
                 "value": 1, "port": 161, "timeout": 2, "retries": 0},
        "ssh": {"user": "admin", "password": "ssh-secret", "command": "reboot"},
    }}


def test_info_does_not_leak_reboot_secrets(monkeypatch):
    monkeypatch.setattr(svc, "_paramiko_available", lambda: False)
    r = _client(cfg=_reboot_cfg()).get("/api/tools/info")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "write-secret" not in body
    assert "ssh-secret" not in body
    data = r.get_json()
    assert data["reboot"]["enabled"] is True
    assert "snmp" in data["reboot"]["available"]


def test_reboot_requires_admin(monkeypatch):
    monkeypatch.setattr(svc, "perform_reboot", lambda *a, **k: {"message": "ok"})
    r = _client(role="operator", cfg=_reboot_cfg()).post(
        "/api/tools/reboot", json={"name": "r1", "method": "snmp", "password": "secret"})
    assert r.status_code == 403


def test_reboot_requires_correct_password(monkeypatch):
    monkeypatch.setattr(svc, "perform_reboot", lambda *a, **k: {"message": "ok"})
    r = _client(cfg=_reboot_cfg()).post(
        "/api/tools/reboot", json={"name": "r1", "method": "snmp", "password": "wrong"})
    assert r.status_code == 403


def test_reboot_disabled_by_config(monkeypatch):
    monkeypatch.setattr(svc, "perform_reboot", lambda *a, **k: {"message": "ok"})
    r = _client(cfg={"remote_reboot": {"enabled": False}}).post(
        "/api/tools/reboot", json={"name": "r1", "method": "snmp", "password": "secret"})
    assert r.status_code == 409


def test_reboot_success_then_cooldown(monkeypatch):
    calls = []
    monkeypatch.setattr(svc, "perform_reboot",
                        lambda dev, method, opts: calls.append((dev["name"], method)) or
                        {"method": method, "message": "sent"})
    c = _client(cfg=_reboot_cfg())
    r = c.post("/api/tools/reboot",
               json={"name": "r1", "method": "snmp", "password": "secret"})
    assert r.status_code == 200 and r.get_json()["ok"] is True
    assert calls == [("r1", "snmp")]
    r = c.post("/api/tools/reboot",
               json={"name": "r1", "method": "snmp", "password": "secret"})
    assert r.status_code == 429


def test_perform_reboot_snmp_builds_set(monkeypatch):
    seen = {}

    class FakeClient:
        def __init__(self, host, community, **kwargs):
            seen["host"] = host
            seen["community"] = community
            seen["kwargs"] = kwargs

        def set(self, oid, value):
            seen["oid"] = oid
            seen["value"] = value

        def close(self):
            seen["closed"] = True

    opts = svc.reboot_options(_reboot_cfg())
    result = svc.perform_reboot(
        {"name": "r1", "ip": "10.0.0.1", "kind": "mikrotik"}, "snmp", opts,
        snmp_client_cls=FakeClient)
    assert result["method"] == "snmp"
    assert seen["host"] == "10.0.0.1" and seen["community"] == "write-secret"
    assert seen["oid"] == "1.3.6.1.4.1.14988.1.1.7.1.0"
    assert seen["value"] == 1 and seen["closed"] is True


def test_perform_reboot_rejects_unknown_method_and_bad_ip():
    opts = svc.reboot_options(_reboot_cfg())
    with pytest.raises(svc.ToolError):
        svc.perform_reboot({"ip": "10.0.0.1"}, "telnet", opts)
    with pytest.raises(svc.ToolError):
        svc.perform_reboot({"ip": "not-an-ip"}, "snmp", opts)


def test_cooldown_helpers():
    svc.mark_reboot("r1", now=1000)
    assert svc.cooldown_remaining("r1", 120, now=1030) == 90
    assert svc.cooldown_remaining("r1", 120, now=1200) == 0
    svc.reset_reboot_state()
    assert svc.cooldown_remaining("r1", 120, now=time.time()) == 0
