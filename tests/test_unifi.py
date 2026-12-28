#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات موصل UniFi دون الحاجة إلى Controller حقيقي."""
import pathlib
import sys
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import discover  # noqa: E402


class Response:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class Session:
    def __init__(self, responses):
        self.responses = responses
        self.headers = {}
        self.verify = None
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        return Response(200, {"meta": {"rc": "ok"}})

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return self.responses.pop(0)

    def close(self):
        pass


def test_unifi_api_key_normalizes_clients(monkeypatch):
    session = Session([Response(200, {"data": [
        {"mac": "AA:BB:CC:DD:EE:FF", "ip": "192.0.2.20", "hostname": "phone",
         "ap_name": "AP-Lobby", "essid": "Office", "rssi": -61,
         "tx_bytes-r": "866 Mbps", "rx_bytes-r": "780 Mbps", "uptime": 120},
        {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "duplicate"},
    ]})])
    fake_requests = types.SimpleNamespace(
        Session=lambda: session,
        RequestException=RuntimeError,
    )
    monkeypatch.setitem(sys.modules, "requests", fake_requests)

    items = discover.fetch_unifi_clients({"unifi": {
        "enabled": True, "url": "https://unifi.example", "site": "default",
        "api_key": "secret-token", "verify_tls": True,
    }})
    assert len(items) == 1
    assert items[0]["mac"] == "aa:bb:cc:dd:ee:ff"
    assert items[0]["signal"] == -61.0
    assert items[0]["tx_rate"] == 866.0
    assert session.headers == {"X-API-KEY": "secret-token"}
    assert session.verify is True
    assert session.calls[0][0] == "GET"


def test_unifi_local_login_and_proxy_fallback(monkeypatch):
    session = Session([Response(200, {"data": [{"mac": "00:11:22:33:44:55"}]})])
    fake_requests = types.SimpleNamespace(
        Session=lambda: session,
        RequestException=RuntimeError,
    )
    monkeypatch.setitem(sys.modules, "requests", fake_requests)

    items = discover.fetch_unifi_clients({"unifi": {
        "enabled": True, "url": "https://unifi.example", "site": "branch-a",
        "user": "admin", "password": "not-logged", "verify_tls": False,
    }})
    assert items[0]["mac"] == "00:11:22:33:44:55"
    assert session.verify is False
    assert [call[0] for call in session.calls] == ["POST", "GET"]
    assert "/proxy/network/api/" in session.calls[1][1]


def test_unifi_disabled_or_invalid_site_is_noop():
    assert discover.fetch_unifi_clients({}) == []
    assert discover.fetch_unifi_clients({"unifi": {"enabled": True,
                                                    "url": "https://u",
                                                    "site": "bad/site"}}) == []


def test_unifi_environment_secrets_tls_text_and_client_cap(monkeypatch):
    session = Session([Response(200, {"data": [
        {"mac": "00:00:00:00:00:01"},
        {"mac": "00:00:00:00:00:02"},
    ]})])
    fake_requests = types.SimpleNamespace(
        Session=lambda: session,
        RequestException=RuntimeError,
    )
    monkeypatch.setitem(sys.modules, "requests", fake_requests)
    monkeypatch.setenv("NABD_UNIFI_API_KEY", "environment-token")
    monkeypatch.setenv("NABD_UNIFI_CA_BUNDLE", "/etc/ssl/internal-ca.pem")

    items = discover.fetch_unifi_clients({"unifi": {
        "enabled": True, "url": "https://unifi.example", "verify_tls": "false",
        "max_clients": 1,
    }})
    assert len(items) == 1
    assert session.headers == {"X-API-KEY": "environment-token"}
    assert session.verify == "/etc/ssl/internal-ca.pem"
