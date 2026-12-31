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
    text = (ROOT / "static" / "i18n.js").read_text(encoding="utf-8")
    match = re.search(r"var DICT = (\{.*?\});\n", text, re.S)
    assert match, "static/i18n.js should embed the translation dictionary"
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
        assert "nabd.lang" in page  # early lang/dir restore, no RTL flash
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
        ["node", str(harness), str(ROOT / "static" / "i18n.js")],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
