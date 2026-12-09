#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PR-1: اختبارات backend/config.py (تحميل + تطبيع + helpers)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.config import (  # noqa: E402
    _as_float,
    _as_int,
    _as_range,
    _norm_hour,
    _normalize_config,
    load_yaml_config,
    resolve_paths,
    secret,
)


def test_resolve_paths_uses_nabd_home(monkeypatch, tmp_path):
    monkeypatch.setenv("NABD_HOME", str(tmp_path))
    paths = resolve_paths()
    assert paths.base == tmp_path.resolve()
    assert paths.config == tmp_path / "config.yaml"
    assert paths.devices == tmp_path / "devices.csv"
    assert paths.db == tmp_path / "nabd.db"


def test_resolve_paths_explicit_base_overrides_env(monkeypatch, tmp_path):
    other = tmp_path / "other"
    monkeypatch.setenv("NABD_HOME", str(tmp_path / "env"))
    paths = resolve_paths(other)
    assert paths.base == other.resolve()


def test_load_yaml_config_rejects_list(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text("- one\n- two\n", encoding="utf-8")
    try:
        load_yaml_config(p)
    except ValueError as e:
        assert "قاموس إعدادات" in str(e)
    else:
        raise AssertionError("ValueError not raised")


def test_load_yaml_config_accepts_empty_and_dict(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text("", encoding="utf-8")
    assert load_yaml_config(p) == {}
    p.write_text("dashboard:\n  port: 8080\n", encoding="utf-8")
    assert load_yaml_config(p) == {"dashboard": {"port": 8080}}


def test_secret_prefers_env(monkeypatch):
    monkeypatch.setenv("NABD_TEST_SECRET", "from-env")
    assert secret("NABD_TEST_SECRET", "from-config") == "from-env"


def test_secret_uses_config_when_env_missing(monkeypatch):
    monkeypatch.delenv("NABD_TEST_SECRET", raising=False)
    assert secret("NABD_TEST_SECRET", "from-config") == "from-config"


def test_secret_rejects_put_placeholder(monkeypatch):
    monkeypatch.delenv("NABD_TEST_SECRET", raising=False)
    assert secret("NABD_TEST_SECRET", "PUT_SECRET_HERE") == ""


def test_secret_env_put_placeholder_is_rejected(monkeypatch):
    monkeypatch.setenv("NABD_TEST_SECRET", "PUT_X")
    assert secret("NABD_TEST_SECRET", "real") == ""


def test_as_int_minimum():
    assert _as_int("5", 1, 0) == 5
    assert _as_int("x", 1, 0) == 1
    assert _as_int(-1, 1, 0) == 1
    assert _as_int(5, 1, 6) == 1
    assert _as_int(2, 1, 0) == 2


def test_as_float_minimum():
    assert _as_float("5.5", 1, 0) == 5.5
    assert _as_float("x", 1, 0) == 1
    assert _as_float(-1, 1, 0.5) == 1
    assert _as_float(2, 1, 0) == 2.0


def test_as_range_clamps():
    assert _as_range("5", 1, 0, 10) == 5.0
    assert _as_range("x", 1, 0, 10) == 1
    assert _as_range(-5, 1, 0, 10) == 0.0
    assert _as_range(50, 1, 0, 10) == 10.0


def test_norm_hour():
    assert _norm_hour(None) is None
    assert _norm_hour("") is None
    assert _norm_hour("x") is None
    assert _norm_hour(-1) is None
    assert _norm_hour(24) is None
    assert _norm_hour("8") == 8
    assert _norm_hour(23) == 23


def test_normalize_config_keeps_dashboard():
    cfg = _normalize_config({
        "dashboard": {
            "host": "0.0.0.0",
            "port": "9090",
            "password": "p",
            "viewer_password": "v",
            "operator_password": "o",
            "mfa_secret": "m",
            "tls_cert": "/c.pem",
            "tls_key": "/k.pem",
            "live_seconds": 10,
            "auth_max_fails": 9,
            "auth_block_seconds": 60,
        }
    })
    dash = cfg["dashboard"]
    assert dash["host"] == "0.0.0.0"
    assert dash["port"] == 9090
    assert dash["password"] == "p"
    assert dash["viewer_password"] == "v"
    assert dash["operator_password"] == "o"
    assert dash["mfa_secret"] == "m"
    assert dash["tls_cert"] == "/c.pem"
    assert dash["tls_key"] == "/k.pem"
    assert dash["live_seconds"] == 10
    assert dash["auth_max_fails"] == 9
    assert dash["auth_block_seconds"] == 60


def test_normalize_config_keeps_snmp():
    cfg = _normalize_config({
        "snmp": {
            "enabled": True,
            "community": " verifycomm ",
            "port": 161,
            "timeout": 2.0,
            "retries": 2,
            "poll_seconds": 90,
            "cpu_warn": 80,
            "mem_warn": 75,
            "rtt_warn": 300.0,
            "sfp_rx_min": -19.5,
            "history_points": 60,
            "alert_cooldown_minutes": 15,
            "v3": {"enabled": True, "user": "u", "security_level": "authNoPriv"},
        }
    })
    snmp = cfg["snmp"]
    assert snmp["community"] == "verifycomm"
    assert snmp["poll_seconds"] == 90
    assert snmp["cpu_warn"] == 80
    assert snmp["mem_warn"] == 75
    assert snmp["rtt_warn"] == 300.0
    assert snmp["sfp_rx_min"] == -19.5
    assert snmp["history_points"] == 60
    assert snmp["alert_cooldown_minutes"] == 15
    assert snmp["v3"]["enabled"] is True
    assert snmp["v3"]["user"] == "u"
    assert snmp["v3"]["security_level"] == "authNoPriv"


def test_normalize_config_defaults_and_no_mutation():
    original = {"check_interval": "5", "dashboard": {"port": "abc"}, "snmp": {"community": ""}}
    snapshot = {"check_interval": "5", "dashboard": {"port": "abc"}, "snmp": {"community": ""}}
    cfg = _normalize_config(original)
    assert original == snapshot
    assert cfg["check_interval"] == 5
    assert cfg["dashboard"]["port"] == 8080
    assert cfg["snmp"]["community"] == "public"
    assert _normalize_config(None)["check_interval"] == 10
    # _as_int returns `default` (not `minimum`) when value < minimum
    assert _normalize_config({"check_interval": "1"})["check_interval"] == 10


def test_normalize_config_notifications_webhook_email_metrics():
    cfg = _normalize_config({
        "notifications": {"port_down": False, "high_cpu": True, "sfp_low": False},
        "webhook": {"enabled": True, "url": " https://hooks.example.com/nabd ",
                    "kinds": "device_down,port_down"},
        "email": {"enabled": False, "host": " smtp.example.com ", "to": "a@example.com,b@example.com"},
        "metrics": {"keep_days": 99, "rollup_enabled": True},
    })
    assert cfg["notifications"]["port_down"] is False
    assert cfg["notifications"]["high_cpu"] is True
    assert cfg["notifications"]["sfp_low"] is False
    assert cfg["webhook"]["kinds"] == ["device_down", "port_down"]
    assert cfg["webhook"]["url"] == "https://hooks.example.com/nabd"
    assert cfg["email"]["host"] == "smtp.example.com"
    assert cfg["email"]["to"] == ["a@example.com", "b@example.com"]
    assert cfg["metrics"]["keep_days"] == 7


if __name__ == "__main__":
    print("Run with: python -m pytest tests/test_config.py")