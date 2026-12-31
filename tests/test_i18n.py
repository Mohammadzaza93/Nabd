#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Arabic/English language toggle: dictionary, page wiring, translation."""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

ARABIC = re.compile(r"[\u0600-\u06FF]")


def _dictionary():
    text = (ROOT / "static" / "i18n-dict.js").read_text(encoding="utf-8")
    match = re.search(r"window\.NabdI18nDict = (\{.*?\});\n", text, re.S)
    assert match, "static/i18n-dict.js should hold the translation dictionary"
    return json.loads(match.group(1))


def test_dictionary_covers_core_ui_and_has_no_arabic_values():
    d = _dictionary()
    assert len(d) > 2000
    for arabic, english in {
        "نبض": "Nabd",
        "مراقبة الشبكة": "Network monitoring",
        "الأجهزة": "Devices",
        "الإعدادات": "Settings",
        "تسجيل الدخول": "Sign in",
    }.items():
        assert d[arabic] == english
    untranslated = {k: v for k, v in d.items() if ARABIC.search(v)}
    assert not untranslated


def test_all_pages_load_i18n_and_restore_saved_language_early():
    from web.pages import LOGIN_PAGE, MARKETING_PAGE, PAGE
    from web.pwa import APP_PAGE, OFFLINE_PAGE, SW_JS

    for page in (LOGIN_PAGE, MARKETING_PAGE, PAGE, APP_PAGE, OFFLINE_PAGE):
        assert "/static/i18n.js" in page
        assert "/static/boot.js" in page  # early lang/dir restore, no RTL flash
    assert "/static/i18n.js" in SW_JS  # cached with the PWA shell
    # i18n must load before app.js so dates/sorting use the chosen locale.
    assert PAGE.index("/static/i18n.js") < PAGE.index("/static/app.js")


def test_app_js_uses_selected_locale_for_dates_and_sorting():
    app_js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    assert "NabdI18n.locale()" in app_js
    assert not re.search(r'toLocale\w*\(\s*["\']ar', app_js)
    assert not re.search(r'localeCompare\([^)]*,\s*["\']ar["\']', app_js)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_translation_of_composed_dynamic_text(tmp_path):
    harness = tmp_path / "harness.js"
    harness.write_text(
        """
const fs = require("fs");
global.window = global;
global.location = {search: "?lang=en"};
const store = {};
global.localStorage = {getItem: k => store[k] || null,
                       setItem: (k, v) => { store[k] = v; }};
global.document = {
  readyState: "complete", title: "نبض — مراقبة الشبكة",
  documentElement: {}, head: {appendChild() {}},
  body: {childNodes: [], nodeType: 1, appendChild() {},
         getAttribute: () => null},
  addEventListener() {},
  createElement: () => ({style: {}, classList: {contains: () => false},
    setAttribute() {}, getAttribute: () => null, addEventListener() {},
    appendChild() {}, childNodes: []}),
  getElementById: () => null, querySelector: () => null,
  querySelectorAll: () => [], dispatchEvent() {}
};
global.MutationObserver = class { observe() {} disconnect() {} };
global.CustomEvent = class { constructor(n, o) { this.detail = o && o.detail; } };
global.confirm = () => true; global.alert = () => {}; global.prompt = () => "";
eval(fs.readFileSync(process.argv[3], "utf8"));
eval(fs.readFileSync(process.argv[2], "utf8"));
const t = window.NabdI18n.t;
const cases = [
  ["نبض — مراقبة الشبكة", "Nabd — Network Monitoring"],
  ["آخر تحديث: ١٢:٣٠", "Last updated: 12:30"],
  ["الأجهزة: 5 | المراقبة: 4", "Devices: 5 | Monitoring: 4"],
  ["الخميس، 31 ديسمبر 2026", "Thursday, 31 December 2026"],
  ["تعذر الدخول", "Sign-in failed"],
  ["بحث عن جهاز", "Search for a device"]
];
for (const [input, expected] of cases) {
  const got = t(input);
  if (got !== expected) {
    console.error(JSON.stringify(input), "->", JSON.stringify(got),
                  "expected", JSON.stringify(expected));
    process.exit(1);
  }
}
if (window.NabdI18n.lang !== "en") process.exit(2);
if (window.NabdI18n.locale() !== "en-GB") process.exit(3);
if (store["nabd.lang"] !== "en") process.exit(4);
console.log("ok");
""",
        encoding="utf-8",
    )
    result = subprocess.run(
        ["node", str(harness), str(ROOT / "static" / "i18n.js"),
         str(ROOT / "static" / "i18n-dict.js")],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_server_translate_and_language_resolution():
    from backend.i18n import (language_from_config, normalize_language,
                              request_language, translate, translate_row)

    assert normalize_language("English") == "en"
    assert normalize_language("fr") == "ar"
    assert language_from_config({"language": "en"}) == "en"
    assert language_from_config({}) == "ar"
    assert request_language({"lang": "en"}, {}, default="ar") == "en"
    assert request_language({}, {"Accept-Language": "en-US,en;q=0.9"}) == "en"
    assert request_language({}, {"Accept-Language": "ar-SY"}) == "ar"
    assert translate("نبض — رسالة تجريبية", "en") == "Nabd — test message"
    assert translate("نبض — رسالة تجريبية", "ar") == "نبض — رسالة تجريبية"
    assert translate_row(["الوقت", "الجهاز", "IP", "الحدث"], "en") == [
        "Time", "Device", "IP", "Event"]
    assert translate_row(["الوقت"], "ar") == ["الوقت"]


def test_config_normalizes_server_language():
    from backend.config import _normalize_config

    assert _normalize_config({"language": "en"})["language"] == "en"
    assert _normalize_config({"language": "xx"})["language"] == "ar"
    assert _normalize_config({})["language"] == "ar"


def test_notifications_are_translated_when_server_language_is_english():
    import queue

    from backend.services.notifications import NotificationService

    service = NotificationService(
        log=lambda msg: None,
        now_str=lambda: "2026-01-01 00:00:00",
        to_int=lambda value, default=0: int(value) if value else default,
        notif_on=lambda kind: True,
        get_version=lambda: "test",
        get_email=lambda: {"enabled": True, "host": "smtp.test", "to": ["a@test"]},
        get_webhook=lambda: {"enabled": True, "url": "https://example.test/hook",
                             "slack_url": "https://hooks.slack.test/x"},
        get_policies=lambda: {"default": {"retries": 2, "interval_minutes": 10,
                                          "fallback_kind": "info"}},
        get_templates=lambda: {"default": ("{first}", "{text}")},
        get_escalation_state=lambda: {},
        escalation_lock=None,
        get_language=lambda: "en",
        get_tg_on=lambda: True,
        get_token=lambda: "token",
        get_chats=lambda: [],
        emailq=queue.Queue(), hookq=queue.Queue(), outq=queue.Queue(),
        email_max_queue=10, hook_max_queue=10, tg_max_queue=10,
        tg_max_pending=10, tg_session=None, hook_session=None,
    )
    service.notify("💓 نبض: رسالة تجريبية ناجحة\nالوقت: الآن", "daily_report")
    for queued in (service.emailq.get_nowait(), service.outq.get_nowait(),
                   service.hookq.get_nowait()[0], service.hookq.get_nowait()[0]):
        assert "Nabd" in queued
        assert not ARABIC.search(queued)


def test_manifest_follows_language():
    from backend.app import create_app

    client = create_app(app_name="nabd-i18n-test").test_client()
    arabic = client.get("/manifest.webmanifest").get_json()
    assert arabic["lang"] == "ar" and arabic["dir"] == "rtl"
    english = client.get("/manifest.webmanifest?lang=en").get_json()
    assert english["name"] == "Nabd — Network Monitoring"
    assert english["lang"] == "en" and english["dir"] == "ltr"
    assert english["shortcuts"][0]["name"] == "Alerts"


def test_events_csv_export_follows_language():
    from flask import Flask

    from backend.api.events import register as register_events

    app = Flask("nabd-i18n-events")
    rows = [(1767225600, "router-1", "192.168.1.1", "down")]
    register_events(
        app, db_exec=lambda sql, args=(): rows, log=lambda msg: None,
        _write_guard=lambda: None, SAMPLE_RANGES={"24h": 86400},
        get_language=lambda: "ar")
    client = app.test_client()
    arabic = client.get("/api/events/export").get_data(as_text=True)
    assert "الوقت" in arabic and "سقوط جهاز" in arabic
    english = client.get("/api/events/export?lang=en").get_data(as_text=True)
    assert "Time,Device,IP,Event" in english
    assert "Device down" in english
    assert not ARABIC.search(english)


def test_no_inline_scripts_styles_or_handlers_for_strict_csp():

    for path in ("web/pages.py", "web/pwa.py",
                 "backend/api/observability.py", "nabd.py"):
        source = (ROOT / path).read_text(encoding="utf-8")
        assert "<style" not in source, path
        assert "onclick=" not in source and "onsubmit=" not in source, path
        for match in re.finditer(r"<script([^>]*)>", source):
            assert "src=" in match.group(1), (path, match.group(0))
    # ترويسات الأمان انتقلت إلى backend/headers.py عند تقسيم nabd.py
    headers_source = (ROOT / "backend/headers.py").read_text(encoding="utf-8")
    assert "script-src 'self';" in headers_source
    assert "unsafe-inline" not in headers_source
    assert "style-src-attr 'none'" in headers_source
    for path in ("web/pages.py", "web/pwa.py", "static/app.js"):
        assert 'style="' not in (ROOT / path).read_text(
            encoding="utf-8"), path


def test_gzip_compresses_bundles_and_dictionary_is_lazy():
    import gzip as gzip_module

    from backend.app import create_app

    client = create_app(app_name="nabd-gzip-test").test_client()
    for path in ("/static/app.js", "/static/i18n-dict.js", "/static/app.css"):
        resp = client.get(path, headers={"Accept-Encoding": "gzip"})
        assert resp.headers.get("Content-Encoding") == "gzip", path
        assert len(gzip_module.decompress(resp.data)) > len(resp.data) * 2
    plain = client.get("/static/app.js")
    assert plain.headers.get("Content-Encoding") is None
    # The engine alone is small; the dictionary is a separate lazy file.
    engine = (ROOT / "static" / "i18n.js").stat().st_size
    dictionary = (ROOT / "static" / "i18n-dict.js").stat().st_size
    assert engine < 30_000 < dictionary
    assert "i18n-dict.js" in (ROOT / "static" / "boot.js").read_text(
        encoding="utf-8")
