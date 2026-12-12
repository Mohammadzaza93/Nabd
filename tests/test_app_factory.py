#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PR-3 partial: tests backend.app.create_app."""
import sys
from pathlib import Path

from flask import Flask

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app import create_app  # noqa: E402


def test_create_app_returns_flask_app():
    app = create_app(runtime=None, app_name="nabd-test")
    assert isinstance(app, Flask)
    assert app.name == "nabd-test"
    assert app.json.ensure_ascii is False
    assert app.config["JSON_AS_ASCII"] is False


def test_runtime_is_attached():
    runtime = object()
    app = create_app(runtime=runtime, app_name="nabd-test")
    assert app.config["runtime"] is runtime


def test_pwa_blueprint_registered():
    app = create_app(app_name="nabd-test")
    endpoints = set(app.view_functions)
    assert "pwa.manifest" in endpoints
    assert "pwa.service_worker" in endpoints
    assert "pwa.icon" in endpoints
    assert "pwa.icon_maskable" in endpoints
    assert "pwa.app_page" in endpoints
    assert "pwa.offline" in endpoints
    assert "pwa.icon_192" in endpoints
    assert "pwa.icon_maskable_512" in endpoints


def test_register_blueprints_hook_called(monkeypatch, tmp_path):
    from flask import Blueprint

    called = {}
    runtime = {"x": 1}

    def register(app, rt):
        called["app"] = app
        called["runtime"] = rt
        extra = Blueprint("extra", __name__)

        @extra.route("/extra-health")
        def extra_health():
            return {"ok": True}

        app.register_blueprint(extra)

    app = create_app(runtime=runtime, register_blueprints=register, app_name="nabd-test")
    assert called["app"] is app
    assert called["runtime"] is runtime

    with app.test_client() as client:
        r = client.get("/extra-health")
        assert r.status_code == 200
        assert r.get_json() == {"ok": True}


def test_existing_blueprints_can_be_registered():
    """App factory doesn't block existing register(app, ...) Blueprints."""
    from flask import Blueprint, jsonify

    app = create_app(app_name="nabd-test")

    bp = Blueprint("devices", __name__)

    @bp.route("/api/devices")
    def api_list_devices():
        return jsonify({"ok": True, "devices": []})

    app.register_blueprint(bp)
    with app.test_client() as client:
        r = client.get("/api/devices")
        assert r.status_code == 200
        assert r.get_json()["ok"] is True


def test_status_endpoint_works(monkeypatch):
    app = create_app(app_name="nabd-test")

    @app.route("/healthz-test")
    def healthz():
        return {"ok": True}

    with app.test_client() as client:
        r = client.get("/healthz-test")
        assert r.status_code == 200
        assert r.get_json()["ok"] is True


def test_does_not_init_db_or_read_config(monkeypatch, tmp_path):
    # No backend.config._load_cfg or Database calls are made by create_app itself.
    def boom(*args, **kwargs):
        raise AssertionError("must not read config/db")

    monkeypatch.setattr("backend.config._load_cfg", boom, raising=False)
    monkeypatch.setattr("db.Database", boom, raising=False)
    app = create_app(runtime=None, app_name="nabd-test")
    assert isinstance(app, Flask)
