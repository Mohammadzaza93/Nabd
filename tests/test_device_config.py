# -*- coding: utf-8 -*-
"""اختبارات منطق إعدادات الأجهزة النقي المنقول خارج nabd.py."""

from backend.domain.device_config import dev_settings, make_dev, parse_sensors


def test_parse_sensors_filters_invalid_values_and_keeps_valid_entries():
    value = [
        {"oid": "1.3.6.1", "name": "Temperature", "unit": "C", "scale": 1},
        {"oid": "bad", "name": "ignored"},
        {"oid": "1.3.6.2", "name": "<script>"},
    ]
    parsed = parse_sensors(value)
    assert [item["name"] for item in parsed] == ["Temperature"]


def test_parse_sensors_strict_mode_reports_invalid_input():
    try:
        parse_sensors([{"oid": "bad", "name": "Temperature"}], strict=True)
    except ValueError as exc:
        assert "OID" in str(exc)
    else:
        raise AssertionError("strict sensor parsing accepted an invalid OID")


def test_make_device_is_deterministic_when_time_is_injected():
    row = {
        "name": "R1", "ip": "192.0.2.1", "kind": "router",
        "group": "Core", "snmp": "on", "sensors": "",
    }
    device = make_dev(row, now=123.0)
    assert device["name"] == "R1"
    assert device["eff"] == "unknown"
    assert device["since"] == 123.0
    assert device["limits"] == dev_settings(row)


def test_domain_device_config_has_no_application_dependencies():
    from pathlib import Path

    source = Path("backend/domain/device_config.py").read_text(encoding="utf-8")
    for forbidden in ("flask", "sqlite3", "requests", "SNMPClient"):
        assert forbidden not in source
