#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار إدارة العملاء المتصلين من UniFi عبر مسار track_wifi الموحد."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import nabd  # noqa: E402
import discover as discover_module  # noqa: E402


def test_unifi_wifi_sync_groups_clients_by_monitored_ap(monkeypatch):
    monkeypatch.setattr(nabd, "CFG", {"unifi": {"enabled": True}})
    monkeypatch.setattr(nabd, "DEVS", {
        "AP-Lobby": {"name": "AP-Lobby", "mac": "aa:bb:cc:dd:ee:01"},
        "AP-Branch": {"name": "AP-Branch", "mac": "aa:bb:cc:dd:ee:02"},
    })
    clients = [
        {"mac": "00:00:00:00:00:01", "ip": "192.0.2.10", "ap": "AP-Lobby",
         "ssid": "Office", "signal": -55},
        {"mac": "00:00:00:00:00:02", "ip": "192.0.2.11", "ap": "AA-BB-CC-DD-EE-02",
         "ssid": "Guest", "signal": -70},
        {"mac": "00:00:00:00:00:03", "ip": "192.0.2.12", "ap": "unknown-ap"},
    ]
    monkeypatch.setattr(discover_module, "fetch_unifi_clients_result",
                        lambda cfg: {"ok": True, "clients": clients})
    monkeypatch.setitem(sys.modules, "discover", discover_module)
    calls = []
    monkeypatch.setattr(nabd, "track_wifi",
                        lambda ap, wifi, arp, now: calls.append((ap, wifi, arp)))

    assert nabd.unifi_wifi_sync() == 2
    assert {call[0] for call in calls} == {"AP-Lobby", "AP-Branch"}
    assert all(len(call[1]) == 1 for call in calls)
    assert all(call[1][0]["source"] == "unifi" for call in calls)
    assert all(call[1][0]["mac"] in call[2] for call in calls)


def test_unifi_wifi_sync_is_noop_when_disabled(monkeypatch):
    monkeypatch.setattr(nabd, "CFG", {"unifi": {"enabled": False}})
    assert nabd.unifi_wifi_sync() == 0
