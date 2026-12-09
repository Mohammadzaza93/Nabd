#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests: backend.domain — pure logic (sanitize, device view, topology) + layer boundary."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.domain import (  # noqa: E402
    build_topology,
    device_view,
    is_sensitive,
    name_of,
    scrub,
)


def test_scrub_removes_sensitive_keys_recursively():
    data = {
        "name": "AP1",
        "password": "nope",
        "snmp_community": "private",
        "nested": {"api_key": "x", "ok": 1},
        "items": [{"token": "t", "keep": "yes"}],
    }
    out = scrub(data)
    text = repr(out)
    assert "nope" not in text
    assert "private" not in text
    assert out["name"] == "AP1"
    assert out["nested"] == {"ok": 1}
    assert out["items"] == [{"keep": "yes"}]


def test_is_sensitive_matches_words_and_exact_keys():
    assert is_sensitive("password")
    assert is_sensitive("widget_token")
    assert is_sensitive("snmp_community")
    assert not is_sensitive("name")
    assert not is_sensitive("ip")


def test_device_view_fields_and_name_fallback():
    dev = {"ip": "192.0.2.3", "kind": "wifi", "eff": "up", "parent": "SW1",
           "password": "nope", "snmp_community": "private"}
    view = device_view("AP1", dev)
    assert view["name"] == "AP1"
    assert view["status"] == "up"
    assert view["kind"] == "wifi"
    assert view["parent"] == "SW1"
    assert "nope" not in repr(view)
    # explicit name field wins over dict key
    assert name_of("key", {"name": "shown"}) == "shown"
    assert name_of("key", {}) == "key"


def test_build_topology_edges_and_orphans():
    devices = {
        "AP1": {"name": "AP1", "kind": "wifi", "parent": "SW1"},
        "SW1": {"name": "SW1", "kind": "switch"},
        "AP2": {"name": "AP2", "kind": "wifi", "parent": "MISSING"},
    }
    out = build_topology(devices)
    assert out["ok"] is True
    assert out["devices_total"] == 3
    assert {"from": "AP1", "to": "SW1", "port": ""} in out["edges"]
    assert out["orphaned_parents"] == ["MISSING"]


def test_domain_layer_has_no_framework_or_io_imports():
    forbidden = ["from flask", "import flask", "import sqlite3", "from db",
                 "import db", "SNMPClient", "librouteros", "smtplib",
                 "requests", "import nabd", "from nabd"]
    for path in (ROOT / "backend" / "domain").glob("*.py"):
        source = path.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in source, f"{token!r} found in {path.name}"


if __name__ == "__main__":
    print("Run with: python -m pytest tests/test_domain.py")
