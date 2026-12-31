# -*- coding: utf-8 -*-
"""Server-side Arabic/English translation for notifications and exports.

The single source of truth for the dictionary is ``static/i18n-dict.js``
(the browser toggle, loaded lazily). This module parses it once and
applies the same translation strategy in Python: exact match first, then
longest Arabic fragments first, then Arabic punctuation/digits. Device and
group names that are not dictionary phrases are left untouched.

The server language comes from ``language: ar|en`` in config.yaml (or the
``NABD_LANGUAGE`` environment variable). Arabic is the default, so existing
installations keep sending exactly the messages they send today.
"""
from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path

_ARABIC_RE = re.compile(r"[\u0600-\u06FF]")
_WORD_RE = re.compile(r"[\u0621-\u064A\u066E-\u06DC\u06DF-\u06FC\u06FF]+")
_DICT_RE = re.compile(r"window\.NabdI18nDict = (\{.*?\});\n", re.S)

_lock = threading.Lock()
_dict = None
_by_word = None
_cache = {}


def normalize_language(value, default="ar"):
    """Return ``"en"`` or ``"ar"`` for any user/config supplied value."""
    text = str(value or "").strip().lower()
    if text in ("en", "eng", "english", "en-gb", "en-us", "الإنجليزية", "انجليزي"):
        return "en"
    if text in ("ar", "ara", "arabic", "ar-sy", "العربية", "عربي"):
        return "ar"
    return default if default in ("ar", "en") else "ar"


def language_from_config(cfg):
    """Effective server language: env override wins over config."""
    env = os.environ.get("NABD_LANGUAGE", "").strip()
    if env:
        return normalize_language(env)
    if isinstance(cfg, dict):
        return normalize_language(cfg.get("language"))
    return "ar"


def request_language(args=None, headers=None, cfg=None, default=None):
    """Resolve a request language: ?lang= > Accept-Language > config."""
    if args is not None:
        try:
            value = args.get("lang")
        except Exception:
            value = None
        if value:
            return normalize_language(value)
    if headers is not None:
        try:
            accept = str(headers.get("Accept-Language") or "")
        except Exception:
            accept = ""
        for part in accept.split(","):
            code = part.split(";")[0].strip().lower()
            if code.startswith("en"):
                return "en"
            if code.startswith("ar"):
                return "ar"
    if cfg is not None:
        return language_from_config(cfg)
    return normalize_language(default)


def _dictionary_path():
    env = os.environ.get("NABD_I18N_DICT", "").strip()
    if env:
        return Path(env)
    return Path(__file__).resolve().parent.parent / "static" / "i18n-dict.js"


def _load_dictionary():
    global _dict, _by_word
    if _dict is not None:
        return _dict, _by_word
    with _lock:
        if _dict is None:
            dictionary = {}
            try:
                text = _dictionary_path().read_text(encoding="utf-8")
                match = _DICT_RE.search(text)
                if match:
                    dictionary = json.loads(match.group(1))
            except Exception:
                dictionary = {}
            by_word = {}
            for key in sorted(dictionary, key=len, reverse=True):
                words = _WORD_RE.findall(key)
                if words:
                    by_word.setdefault(words[0], []).append(key)
            _dict, _by_word = dictionary, by_word
    return _dict, _by_word


def _normalize_digits(text):
    return "".join(
        str(ord(ch) - 0x0660) if "\u0660" <= ch <= "\u0669"
        else str(ord(ch) - 0x06F0) if "\u06F0" <= ch <= "\u06F9"
        else ch
        for ch in text
    )


def translate(text, language="en"):
    """Translate Arabic server text to English; Arabic passes through."""
    if language != "en" or text is None:
        return text
    if not isinstance(text, str):
        text = str(text)
    if not _ARABIC_RE.search(text):
        return text
    cached = _cache.get(text)
    if cached is not None:
        return cached
    dictionary, by_word = _load_dictionary()
    trimmed = text.strip()
    if trimmed in dictionary:
        out = text.replace(trimmed, dictionary[trimmed], 1)
    else:
        candidates = []
        seen = set()
        for word in _WORD_RE.findall(trimmed):
            for key in by_word.get(word, ()):
                if key not in seen:
                    seen.add(key)
                    candidates.append(key)
        out = text
        for key in sorted(candidates, key=len, reverse=True):
            if len(key) < 2:
                continue
            if key in out:
                out = out.replace(key, dictionary[key])
        out = (out.replace("،", ",").replace("؛", ";").replace("؟", "?")
                  .replace("«", "\u201c").replace("»", "\u201d"))
    out = _normalize_digits(out)
    if len(_cache) > 4000:
        _cache.clear()
    _cache[text] = out
    return out


def translate_row(row, language="en"):
    """Translate every string cell of a CSV row."""
    if language != "en":
        return list(row)
    return [translate(cell, language) if isinstance(cell, str) else cell
            for cell in row]
