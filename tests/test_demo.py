# -*- coding: utf-8 -*-
"""Demo mode seeding."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.services.demo import DEMO_DEVICES, seed_demo  # noqa: E402


def test_seed_only_when_empty():
    added = []
    assert seed_demo(added.append, []) == len(DEMO_DEVICES)
    assert added[0]["kind"] == "router"
    # parents reference earlier devices so topology renders immediately
    names = [d["name"] for d in DEMO_DEVICES]
    for device in DEMO_DEVICES:
        if device.get("parent"):
            assert names.index(device["parent"]) < names.index(device["name"])
    assert seed_demo(added.append, ["existing"]) == 0


def test_demo_mode_is_read_only_viewer(monkeypatch):
    """NABD_DEMO=1: auto viewer, reads allowed, writes blocked."""
    from flask import Flask, Response, g, jsonify, redirect, request

    from backend import auth_gate
    from backend.core import auth

    monkeypatch.setenv("NABD_DEMO", "1")
    ns = {
        "auth": auth, "g": g, "request": request, "jsonify": jsonify,
        "redirect": redirect, "Response": Response,
        "_trusted_request_host": lambda: True,
        "os": __import__("os"),
    }
    auth_gate.configure(namespace=lambda: ns)
    app = Flask(__name__)

    with app.test_request_context("/", method="GET"):
        assert auth_gate._auth() is None
        assert g.role == auth.VIEWER
    with app.test_request_context("/api/devices", method="POST"):
        resp, status = auth_gate._auth()
        assert status == 403
    with app.test_request_context("/api/settings", method="PUT"):
        resp, status = auth_gate._auth()
        assert status == 403
    with app.test_request_context("/api/prefs", method="PUT"):
        assert auth_gate._auth() is None
    with app.test_request_context("/api/users", method="GET"):
        resp, status = auth_gate._auth()
        assert status == 403  # admin-only area hidden from demo viewers


def test_demo_state_devices_shape():
    import time

    from backend.services.demo import demo_state_devices, demo_state_events

    devs = demo_state_devices(time.time())
    assert len(devs) == len(DEMO_DEVICES)
    assert {d["eff"] for d in devs} <= {"up", "down", "unreachable", "unknown"}
    assert any(d["eff"] == "down" for d in devs)  # shows an alert state
    for d in devs:
        for key in ("name", "ip", "kind", "group", "parent", "rtt",
                    "since", "reason", "blocked_by", "snmp_info"):
            assert key in d
    assert demo_state_events(time.time())


def test_demo_cookie_session_is_read_only(monkeypatch):
    """In-site /demo cookie: viewer + read-only even without NABD_DEMO."""
    from flask import Flask, Response, g, jsonify, redirect, request

    from backend import auth_gate
    from backend.core import auth

    monkeypatch.delenv("NABD_DEMO", raising=False)
    ns = {
        "auth": auth, "g": g, "request": request, "jsonify": jsonify,
        "redirect": redirect, "Response": Response,
        "_trusted_request_host": lambda: True,
        "os": __import__("os"),
    }
    auth_gate.configure(namespace=lambda: ns)
    app = Flask(__name__)
    headers = {"Cookie": "nabd_demo=1"}
    with app.test_request_context("/", method="GET", headers=headers):
        assert auth_gate._auth() is None
        assert g.role == auth.VIEWER
    with app.test_request_context("/api/devices", method="DELETE",
                                  headers=headers):
        resp, status = auth_gate._auth()
        assert status == 403
