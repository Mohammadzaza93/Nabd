#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار جلب عملاء الواي فاي من RouterOS API بمحاكي (بلا راوتر حقيقي)."""
import pathlib
import sys
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import discover  # noqa: E402


class FakeApi:
    def __init__(self, tables):
        self.tables = tables

    def path(self, *parts):
        key = "/".join(parts)
        if key not in self.tables:
            raise RuntimeError(f"no such command or directory ({parts[-1]})")
        return iter([dict(x) for x in self.tables[key]])

    def close(self):
        pass


def _patch(monkeypatch, tables):
    fake = types.ModuleType("librouteros")
    fake.connect = lambda **kw: FakeApi(tables)
    monkeypatch.setitem(sys.modules, "librouteros", fake)


CFG = {"router": {"host": "192.0.2.1", "user": "u", "password": "p"}}


def test_wifi_v7_table(monkeypatch):
    _patch(monkeypatch, {
        "interface/wifi/registration-table": [{
            "mac-address": "AA:BB:CC:DD:EE:FF", "interface": "wifi1",
            "ssid": "Office", "signal": "-61", "tx-rate": "866Mbps",
            "rx-rate": "780Mbps", "uptime": "1h2m3s"}],
    })
    items = discover.fetch_wifi_clients(CFG)
    assert len(items) == 1, items
    item = items[0]
    assert item["mac"] == "aa:bb:cc:dd:ee:ff"
    assert item["signal"] == -61.0
    assert item["tx_rate"] == 866.0
    assert item["ssid"] == "Office"


def test_wifi_v6_table_and_dedupe(monkeypatch):
    _patch(monkeypatch, {
        "interface/wireless/registration-table": [{
            "mac-address": "AA:BB:CC:DD:EE:01", "interface": "wlan1",
            "signal-strength": "-72dBm@6Mbps", "tx-rate": "54Mbps"}],
        "interface/wifi/registration-table": [{
            "mac-address": "AA:BB:CC:DD:EE:01", "interface": "wifi1",
            "signal": "-70", "tx-rate": "300Mbps"}],
    })
    items = discover.fetch_wifi_clients(CFG)
    assert len(items) == 1, items   # نفس MAC لا يتكرر بين الجدولين
    assert items[0]["signal"] == -72.0
    assert items[0]["interface"] == "wlan1"


def test_no_wifi_tables(monkeypatch):
    _patch(monkeypatch, {})
    assert discover.fetch_wifi_clients(CFG) == []
