#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات ميزة «تطبيق الجوال» (PWA): البيان، الأيقونات، صفحة التثبيت، عامل الخدمة."""
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app import create_app  # noqa: E402


def _client():
    return create_app(app_name="nabd-pwa-test").test_client()


def test_manifest_is_installable():
    with _client() as c:
        r = c.get("/manifest.webmanifest")
        assert r.status_code == 200
        assert "manifest" in r.mimetype
        m = json.loads(r.get_data(as_text=True))
    assert m["display"] == "standalone"
    assert m["start_url"] == "/"
    assert m["dir"] == "rtl"
    sizes = {i["sizes"] for i in m["icons"]}
    assert "192x192" in sizes and "512x512" in sizes
    assert any(i.get("purpose") == "maskable" for i in m["icons"])
    assert m["shortcuts"], "manifest should expose shortcuts"


def _png_size(payload: bytes):
    assert payload[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = struct.unpack(">II", payload[16:24])
    return width, height


def test_png_icons_have_correct_dimensions():
    with _client() as c:
        for path, size in (("/icon-192.png", 192), ("/icon-512.png", 512),
                           ("/icon-maskable-512.png", 512),
                           ("/apple-touch-icon.png", 180)):
            r = c.get(path)
            assert r.status_code == 200, path
            assert r.mimetype == "image/png"
            assert _png_size(r.get_data()) == (size, size), path


def test_icon_generation_is_cached_and_stable():
    from web.pwa import _icon_png

    _icon_png.cache_clear()
    first = _icon_png(192, False)
    second = _icon_png(192, False)
    assert first == second
    assert _icon_png.cache_info().hits >= 1


def test_app_install_page_is_public_and_explains_no_store():
    with _client() as c:
        r = c.get("/app")
        assert r.status_code == 200
        html = r.get_data(as_text=True)
    assert "تطبيق نبض" in html
    assert "بدون متجر" in html
    assert "/manifest.webmanifest" in html
    assert 'id="install"' in html


def test_offline_page_available():
    with _client() as c:
        r = c.get("/offline")
        assert r.status_code == 200
        assert "لا يوجد اتصال" in r.get_data(as_text=True)


def test_service_worker_handles_offline_navigation():
    with _client() as c:
        r = c.get("/sw.js")
        assert r.status_code == 200
        assert "application/javascript" in r.mimetype or "text/javascript" in r.mimetype
        js = r.get_data(as_text=True)
    assert 'caches.match("/offline")' in js
    assert 'req.mode === "navigate"' in js
    assert 'url.pathname.startsWith("/api/")' in js
    assert "/static/app.css" in js
