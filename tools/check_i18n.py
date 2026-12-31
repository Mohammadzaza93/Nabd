#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fail when Arabic UI/server text has no English translation.

Extracts user-facing string literals from Python and JavaScript sources,
plus text/attributes from the HTML page templates, and verifies that the
shared dictionary (static/i18n-dict.js, via backend.i18n) translates each
one fully to English. Run in CI so new Arabic text cannot ship untranslated:

    python tools/check_i18n.py
"""
from __future__ import annotations

import ast
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.i18n import translate  # noqa: E402

ARABIC = re.compile(r"[\u0600-\u06FF]")
# Intentionally Arabic: the toggle label that switches back to Arabic, and
# the example YAML/config content shown inside the settings editor.
ALLOWLIST = ("العربية",)
SKIP_FILES = {"backend/i18n.py", "backend/services/demo.py"}  # demo device names are sample user data


def _allowed(text):
    if text.strip() in ALLOWLIST:
        return True
    # config.yaml serializer comments (not UI): "key: value  # شرح"
    if re.match(r"^[A-Za-z_][\w.]*:.*#", text):
        return True
    # Example YAML/config snippets embedded in the settings editor.
    if "devices:" in text or "telegram:" in text and "chat_ids" in text:
        return True
    return False


def _check(text, source, missing):
    if not text or not ARABIC.search(text) or _allowed(text):
        return
    if ARABIC.search(translate(text, "en")):
        missing.append((source, text))


def python_strings(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings, joined_parts = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef,
                             ast.AsyncFunctionDef, ast.ClassDef)):
            if (node.body and isinstance(node.body[0], ast.Expr)
                    and isinstance(node.body[0].value, ast.Constant)):
                docstrings.add(id(node.body[0].value))
        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.Constant):
                    joined_parts.add(id(value))
            assembled = "".join(
                v.value if isinstance(v, ast.Constant) else " X "
                for v in node.values)
            if len(assembled) <= 2000 and "<!doctype" not in assembled.lower():
                yield assembled
    for node in ast.walk(tree):
        if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                and id(node) not in docstrings
                and id(node) not in joined_parts
                and len(node.value) <= 2000):
            yield node.value


def js_strings(path):
    """Yield string/template literals, skipping comments."""
    text = path.read_text(encoding="utf-8")
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and text[i + 1:i + 2] == "/":
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if ch == "/" and text[i + 1:i + 2] == "*":
            end = text.find("*/", i)
            i = n if end < 0 else end + 2
            continue
        if ch in "\"'`":
            quote, i, buf = ch, i + 1, []
            while i < n:
                cur = text[i]
                if cur == "\\":
                    esc = text[i + 1:i + 2]
                    if esc == "u" and re.match(r"[0-9a-fA-F]{4}", text[i + 2:i + 6]):
                        buf.append(chr(int(text[i + 2:i + 6], 16)))
                        i += 6
                        continue
                    buf.append({"n": "\n", "t": "\t"}.get(esc, esc))
                    i += 2
                    continue
                if quote == "`" and cur == "$" and text[i + 1:i + 2] == "{":
                    buf.append(" X ")
                    depth, i = 1, i + 2
                    while i < n and depth:
                        if text[i] == "{":
                            depth += 1
                        elif text[i] == "}":
                            depth -= 1
                        i += 1
                    continue
                if cur == quote:
                    i += 1
                    break
                buf.append(cur)
                i += 1
            yield "".join(buf)
            continue
        i += 1


class _PageText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        for name, value in attrs:
            if value and name in ("title", "placeholder", "aria-label", "alt"):
                self.parts.append(value)

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip and data.strip():
            self.parts.append(data.strip())


def page_strings():
    from web.pages import LOGIN_PAGE, MARKETING_PAGE, PAGE
    from web.pwa import APP_PAGE, OFFLINE_PAGE
    from backend.api.meta import _DOCS_PAGE
    for name, html in (("PAGE", PAGE), ("LOGIN_PAGE", LOGIN_PAGE),
                       ("MARKETING_PAGE", MARKETING_PAGE),
                       ("APP_PAGE", APP_PAGE), ("OFFLINE_PAGE", OFFLINE_PAGE),
                       ("DOCS_PAGE", _DOCS_PAGE)):
        parser = _PageText()
        parser.feed(html)
        for part in parser.parts:
            yield name, part


def main():
    missing = []
    py_files = (sorted((ROOT / "backend").rglob("*.py"))
                + sorted((ROOT / "web").rglob("*.py"))
                + [ROOT / "nabd.py"])
    for path in py_files:
        rel = str(path.relative_to(ROOT))
        if rel in SKIP_FILES:
            continue
        for text in python_strings(path):
            _check(text, rel, missing)
    for path in sorted((ROOT / "static").glob("*.js")):
        if path.name in ("i18n.js", "i18n-dict.js", "qrcode.min.js"):
            continue
        for text in js_strings(path):
            _check(text, str(path.relative_to(ROOT)), missing)
    for name, text in page_strings():
        _check(text, f"web page {name}", missing)

    seen, unique = set(), []
    for source, text in missing:
        if text not in seen:
            seen.add(text)
            unique.append((source, text))
    if unique:
        print(f"{len(unique)} Arabic string(s) without a full English "
              "translation. Add them to static/i18n-dict.js:")
        for source, text in unique:
            print(f"  [{source}] {text!r}")
        return 1
    print("i18n coverage OK: every Arabic UI/server string translates to English.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
