#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""نبض (Nabd) - نظام مراقبة الشبكة
ping دوري + تبعيات الأجهزة + إشعارات تيليجرام + لوحة تحكم عربية.

الإعداد التفاعلي: python nabd.py --setup
التشغيل:        python nabd.py
فحص الإعدادات:  python nabd.py --check
معرفة chat id:  python nabd.py --chat-id
اكتشاف من الراوتر: python nabd.py --discover
فحص ذاتي:       python nabd.py --scan
رسالة تجريبية:  python nabd.py --test
تقرير قاعدة البيانات: python nabd.py --db-health
"""
import copy
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import platform
import queue
import re
import secrets
import shutil
import smtplib
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import uuid
import base64
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime
from email.message import EmailMessage
from urllib.parse import urlparse, quote

import requests
import yaml
from flask import Flask, Response, g, jsonify, redirect, request, send_file, stream_with_context

try:
    from snmp import SNMPClient, SNMPError, SNMPTimeout, oid_under, to_int
    from db import Database
    from backend.api.status import collector_payload
    from backend.core.alerts import FailureTracker
    from backend.core.diagnosis import diagnose, root_cause
    from backend.core import auth
    from backend.storage.retention import RetentionPolicy
    from backend.storage.time_series import SampleStore
    from collector.publisher import ResultPublisher
    from collector.probes.ping import PingProbe
    from collector.scheduler import ProbeScheduler, as_targets
    from web.pwa import pwa as pwa_bp
except ImportError:  # تشغيل nabd.py من مجلد آخر
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from snmp import SNMPClient, SNMPError, SNMPTimeout, oid_under, to_int
    from db import Database
    from backend.api.status import collector_payload
    from backend.core.alerts import FailureTracker
    from backend.core.diagnosis import diagnose, root_cause
    from backend.core import auth
    from backend.storage.retention import RetentionPolicy
    from backend.storage.time_series import SampleStore
    from collector.publisher import ResultPublisher
    from collector.probes.ping import PingProbe
    from collector.scheduler import ProbeScheduler, as_targets
    from web.pwa import pwa as pwa_bp

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

VERSION = "2.7"
BASE = os.environ.get("NABD_HOME") or os.path.dirname(os.path.abspath(__file__))
IS_WIN = platform.system() == "Windows"
DB = os.path.join(BASE, "nabd.db")
CONFIG_PATH = os.path.join(BASE, "config.yaml")
DEVICES_PATH = os.path.join(BASE, "devices.csv")


def _fail(msg):
    print(f"خطأ: {msg}", flush=True)
    sys.exit(1)


# ---------------------------------------------------------------- الإعدادات
def _load_cfg():
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except FileNotFoundError:
        _fail(f"لم أجد ملف الإعدادات: {CONFIG_PATH}")
    except yaml.YAMLError as e:
        _fail(f"config.yaml غير صالح: {e}")
    if not isinstance(data, dict):
        _fail("config.yaml يجب أن يحتوي على قاموس إعدادات")
    return data


CFG = _load_cfg()
DBM = Database(BASE, CFG.get("database") or {})
SAMPLE_STORE = SampleStore(DBM)
COLLECTOR_PUBLISHER = ResultPublisher()
COLLECTOR_SERVICE = None
PING_TRACKER = None


def _as_int(value, default, minimum=0):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def _as_float(value, default, minimum=0.0):
    try:
        value = float(value)
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def _as_range(value, default, low, high):
    try:
        value = float(value)
    except (TypeError, ValueError):
        return default
    return min(high, max(low, value))


TG = CFG.get("telegram") or {}
TOKEN = os.environ.get("NABD_TELEGRAM_TOKEN", "").strip() or str(TG.get("token") or "").strip()
CHATS = [str(c).strip() for c in (TG.get("chat_ids") or []) if str(c).strip()]
TOKEN_OK = bool(TOKEN) and not TOKEN.startswith("PUT_")
TG_ON = TOKEN_OK and bool(CHATS) and not any(c.startswith("PUT_") for c in CHATS)

INTERVAL = _as_int(CFG.get("check_interval", 10), 10, 2)
THRESH = _as_int(CFG.get("fail_threshold", 3), 3, 1)
WORKERS = _as_int(CFG.get("workers", 100), 100, 1)
PROBE_TIMEOUT = _as_range(CFG.get("check_timeout_seconds", 3), 3, 0.5, 30)
PING_TRACKER = FailureTracker(THRESH)
EVENTS_KEEP_DAYS = _as_int(CFG.get("events_retention_days", 30), 30, 1)
HB_HOUR = CFG.get("heartbeat_hour", 8)
if HB_HOUR is not None:
    try:
        HB_HOUR = int(HB_HOUR)
        if not 0 <= HB_HOUR <= 23:
            HB_HOUR = None
    except (TypeError, ValueError):
        HB_HOUR = None

PING_SAMPLES = _as_int(CFG.get("ping_samples", 3), 3, 1)
PING_INTERVAL = _as_float(CFG.get("ping_interval", 0.5), 0.5, 0.1)
PING_TIMEOUT = _as_range(CFG.get("ping_timeout", 1.0), 1.0, 0.5, 10)

# Probe types
PROBE_PING = "ping"
PROBE_HTTP = "http"
PROBE_TCP = "tcp"
PROBE_DNS = "dns"

# Default thresholds per device type
THRESHOLDS_DEFAULTS = {
    "server": {"cpu_warn": 85, "mem_warn": 85, "rtt_warn": 200.0, "sfp_rx_min": -20.0},
    "switch": {"cpu_warn": 80, "mem_warn": 80, "rtt_warn": 100.0, "sfp_rx_min": -20.0},
    "ap": {"cpu_warn": 75, "mem_warn": 75, "rtt_warn": 50.0, "sfp_rx_min": -20.0},
    "router": {"cpu_warn": 80, "mem_warn": 80, "rtt_warn": 100.0, "sfp_rx_min": -20.0},
    "default": {"cpu_warn": 85, "mem_warn": 85, "rtt_warn": 200.0, "sfp_rx_min": -20.0},
}

DASH = CFG.get("dashboard") or {}
DASH_PW = os.environ.get("NABD_DASH_PASSWORD", "") or str(DASH.get("password") or "")
VIEWER_PW = os.environ.get("NABD_VIEWER_PASSWORD", "") or str(DASH.get("viewer_password") or "")
OPERATOR_PW = os.environ.get("NABD_OPERATOR_PASSWORD", "") or str(DASH.get("operator_password") or "")
MFA_SECRET = os.environ.get("NABD_MFA_SECRET", "") or str(DASH.get("mfa_secret") or "")
SESSIONS = auth.Sessions()
TLS_CERT = os.environ.get("NABD_TLS_CERT", "") or str(DASH.get("tls_cert") or "")
TLS_KEY = os.environ.get("NABD_TLS_KEY", "") or str(DASH.get("tls_key") or "")
DASH_HOST = str(DASH.get("host") or "127.0.0.1")
DASH_PORT = _as_int(DASH.get("port", 8080), 8080, 1)
LIVE_SECONDS = _as_int(DASH.get("live_seconds", 5), 5, 2)
# حماية اللوحة من تخمين كلمة المرور: حظر مؤقت لكل عنوان IP بعد محاولات فاشلة
AUTH_MAX_FAILS = _as_int(DASH.get("auth_max_fails", 6), 6, 3)
AUTH_BLOCK_SECONDS = _as_int(DASH.get("auth_block_seconds", 300), 300, 30)
AUTH_WINDOW_SECONDS = 600
AUTH_FAILS = {}          # ip -> {"until": float, "times": deque}
AUTH_FAIL_LOCK = threading.Lock()

DISC = CFG.get("discover") or {}
SCAN = CFG.get("scan") or {}
_DR = DISC.get("router") or {}
DISC_ON = bool(_DR.get("host")) and bool(_DR.get("password")) and not str(_DR.get("password")).startswith("PUT_")

NOTIF_KEYS = ("device_down", "device_up", "internet", "new_device", "daily_report",
              "port_down", "high_cpu", "high_mem", "high_rtt", "sfp_low",
              "custom_sensor", "new_client")
NOTIF = dict(CFG.get("notifications") or {})

# Escalation policies: {kind: {"retries": count, "interval_minutes": int, "fallback_kind": "kind"}}
ESCALATION_POLICIES = {
    "critical": {"retries": 3, "interval_minutes": 5, "fallback_kind": "warning"},
    "down": {"retries": 2, "interval_minutes": 10, "fallback_kind": "warning"},
    "default": {"retries": 2, "interval_minutes": 10, "fallback_kind": "info"},
}

# Notification templates: {kind: (short_text, long_text)}
# تُملأ المتغيرات {first}، {text}، {kind}، {time} فقط؛ أي متغير غير معروف يُترك كما هو.
NOTIF_TEMPLATES = {
    "critical": (
        "🚨 {first}",
        "🚨 تنبيه طارئ [{kind}]\n{text}\n\nالتوقيت: {time}"
    ),
    "down": (
        "❌ {first}",
        "❌ تفاصيل السقوط [{kind}]\n{text}\n\nالتوقيت: {time}"
    ),
    "default": (
        "🔔 {first}",
        "🔔 تنبيه [{kind}]\n{text}\n\nالتوقيت: {time}"
    ),
}

# Escalation state trackers: {kind: {"first": ts, "last": ts, "count": n, "fallback": bool}}
ESCALATION_STATE = {}
ESC_LOCK = threading.Lock()

# Prometheus metrics placeholder (ملؤه server.py أو collector)
PROMETHEUS_METRICS = """# HELP nabd_device_up Device status (1=up, 0=down)
# TYPE nabd_device_up gauge
nabd_device_up{{name="{name}", kind="{kind}"}} {up}
# HELP nabd_device_rtt Device RTT in milliseconds
# TYPE nabd_device_rtt gauge
nabd_device_rtt{{name="{name}"}} {rtt}
# HELP nabd_device_cpu Device CPU percentage
# TYPE nabd_device_cpu gauge
nabd_device_cpu{{name="{name}"}} {cpu}
# HELP nabd_device_mem Device memory percentage
# TYPE nabd_device_mem gauge
nabd_device_mem{{name="{name}"}} {mem}
# HELP nabd_device_rtt_warn Device RTT warning threshold
# TYPE nabd_device_rtt_warn gauge
nabd_device_rtt_warn{{name="{name}"}} {rtt_warn}
"""

# Webhook retry queue configuration
WEBHOOK_RETRY_MAX = 3
WEBHOOK_RETRY_BASE_DELAY = 30  # seconds
CFG_LOCK = threading.RLock()
DISCOVER_LOCK = threading.Lock()
SCAN_LOCK = threading.Lock()
SCAN_STATE = {"running": False, "started": 0.0, "finished": 0.0, "total": 0,
              "done": 0, "alive": 0, "results": [], "error": "", "subnets": []}

# ---------------------------------------------------------------- حالة SNMP
SNMP = dict(CFG.get("snmp") or {})
SNMP_ON = bool(SNMP.get("enabled", True))
EMAIL = dict(CFG.get("email") or {})
SNMP_LOCK = threading.RLock()
SNMP_POLL_LOCK = threading.Lock()
SNMP_STATE = {}          # اسم الجهاز -> آخر نتيجة استعلام كاملة
SNMP_HISTORY = {}        # اسم الجهاز -> deque([(ts, in_bps, out_bps)])
SNMP_PREV = {}           # اسم الجهاز -> {ifindex: (ts, in_octets, out_octets, oper)}
SNMP_ALERTS = {}         # (نوع, جهاز, مفتاح) -> آخر وقت إرسال
SNMP_POLL_STATE = {"running": False, "started": 0.0, "finished": 0.0,
                   "done": 0, "total": 0, "ok": 0, "error": ""}
SNMP_KINDS = {"router", "switch", "mikrotik", "routeros", "wifi", "ap", "ubiquiti",
              "ubnt", "wireless", "sfp"}
EMAILQ = queue.Queue()
EMAIL_MAX_QUEUE = 200
WEBHOOK = dict(CFG.get("webhook") or {})
HOOKQ = queue.Queue()
HOOK_MAX_QUEUE = 200

# ---------------------------------------------------------------- سجل القياسات
METRICS = dict(CFG.get("metrics") or {})
METRICS_ON = bool(METRICS.get("enabled", True))
METRICS_STEP = _as_int(METRICS.get("sample_seconds", 60), 60, 10)
METRICS_ROLLUP_ON = bool(METRICS.get("rollup_enabled", True))
METRICS_KEEP_DAYS = _as_int(METRICS.get("keep_days", 7), 7, 1)
if METRICS_ROLLUP_ON:
    METRICS_KEEP_DAYS = min(METRICS_KEEP_DAYS, 7)
METRICS_ROLLUP_KEEP_DAYS = _as_int(METRICS.get("rollup_keep_days", 90), 90, 1)
RETENTION = RetentionPolicy(METRICS_KEEP_DAYS, METRICS_ROLLUP_KEEP_DAYS,
                            enabled=METRICS_ROLLUP_ON)
LAST_SAMPLE = 0.0
MAINT_LOCK = threading.RLock()



def _norm_hour(value):
    if value is None or value == "":
        return None
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    return value if 0 <= value <= 23 else None


def notif_on(kind):
    return bool(NOTIF.get(kind, True))


def _normalize_config(cfg):
    """يكمل المفاتيح الناقصة حتى تعمل الإعدادات القادمة من الواجهة بأمان."""
    cfg = copy.deepcopy(cfg) if isinstance(cfg, dict) else {}
    tg = cfg.get("telegram") or {}
    cfg["telegram"] = tg
    tg["token"] = str(tg.get("token") or "")
    chats = tg.get("chat_ids") or []
    if isinstance(chats, str):
        chats = [chats]
    tg["chat_ids"] = [str(x).strip() for x in chats if str(x).strip()]

    nots = cfg.get("notifications") or {}
    cfg["notifications"] = nots
    for key in NOTIF_KEYS:
        nots[key] = bool(nots.get(key, True))

    dash = cfg.get("dashboard") or {}
    cfg["dashboard"] = dash
    dash["host"] = str(dash.get("host") or "127.0.0.1")
    dash["port"] = _as_int(dash.get("port", 8080), 8080, 1)
    dash["password"] = str(dash.get("password") or "")
    dash["viewer_password"] = str(dash.get("viewer_password") or "")
    dash["operator_password"] = str(dash.get("operator_password") or "")
    dash["mfa_secret"] = str(dash.get("mfa_secret") or "")
    dash["tls_cert"] = str(dash.get("tls_cert") or "")
    dash["tls_key"] = str(dash.get("tls_key") or "")
    dash["live_seconds"] = _as_int(dash.get("live_seconds", 5), 5, 2)
    dash["auth_max_fails"] = _as_int(dash.get("auth_max_fails", 6), 6, 3)
    dash["auth_block_seconds"] = _as_int(dash.get("auth_block_seconds", 300), 300, 30)

    disc = cfg.get("discover") or {}
    cfg["discover"] = disc
    dr = disc.get("router") or {}
    disc["router"] = dr
    dr["host"] = str(dr.get("host") or "")
    dr["user"] = str(dr.get("user") or "nabd")
    dr["password"] = str(dr.get("password") or "")
    dr["port"] = _as_int(dr.get("port", 8728), 8728, 1)
    disc["auto_minutes"] = _as_float(disc.get("auto_minutes", 30), 30, 0)
    disc["exclude_interfaces"] = list(disc.get("exclude_interfaces") or [])
    disc["only_interfaces"] = list(disc.get("only_interfaces") or [])
    disc["port_map"] = dict(disc.get("port_map") or {})
    disc["new_group"] = str(disc.get("new_group") or "مكتشف")
    disc["max_new_per_run"] = _as_int(disc.get("max_new_per_run", 400), 400, 1)

    scan = cfg.get("scan") or {}
    cfg["scan"] = scan
    scan["subnets"] = [str(x).strip() for x in (scan.get("subnets") or []) if str(x).strip()]
    scan["auto_minutes"] = _as_float(scan.get("auto_minutes", 0), 0, 0)

    snmp = cfg.get("snmp") or {}
    cfg["snmp"] = snmp
    snmp["enabled"] = bool(snmp.get("enabled", True))
    snmp["community"] = str(snmp.get("community") or "public").strip() or "public"
    snmp["port"] = _as_int(snmp.get("port", 161), 161, 1)
    snmp["timeout"] = _as_range(snmp.get("timeout", 1.5), 1.5, 0.2, 15)
    snmp["retries"] = _as_int(snmp.get("retries", 1), 1, 0)
    snmp["poll_seconds"] = _as_int(snmp.get("poll_seconds", 60), 60, 10)
    snmp["cpu_warn"] = _as_int(snmp.get("cpu_warn", 85), 85, 1)
    snmp["mem_warn"] = _as_int(snmp.get("mem_warn", 85), 85, 1)
    snmp["rtt_warn"] = _as_range(snmp.get("rtt_warn", 200.0), 200.0, 1, 600000)
    snmp["sfp_rx_min"] = _as_range(snmp.get("sfp_rx_min", -20.0), -20.0, -60, 10)
    snmp["history_points"] = _as_int(snmp.get("history_points", 120), 120, 10)
    snmp["alert_cooldown_minutes"] = _as_int(
        snmp.get("alert_cooldown_minutes", 30), 30, 0)

    met = cfg.get("metrics") or {}
    cfg["metrics"] = met
    met["enabled"] = bool(met.get("enabled", True))
    met["sample_seconds"] = _as_int(met.get("sample_seconds", 60), 60, 10)
    met["rollup_enabled"] = bool(met.get("rollup_enabled", True))
    met["keep_days"] = _as_int(met.get("keep_days", 7), 7, 1)
    if met["rollup_enabled"]:
        met["keep_days"] = min(met["keep_days"], 7)
    met["rollup_keep_days"] = _as_int(met.get("rollup_keep_days", 90), 90, 1)

    hook = cfg.get("webhook") or {}
    cfg["webhook"] = hook
    hook["enabled"] = bool(hook.get("enabled", False))
    hook["url"] = str(hook.get("url") or "").strip()
    hook["secret"] = str(hook.get("secret") or "")
    hook["slack_url"] = str(hook.get("slack_url") or "").strip()
    hook["teams_url"] = str(hook.get("teams_url") or "").strip()
    kinds = hook.get("kinds") or []
    if isinstance(kinds, str):
        kinds = re.split(r"[,،\s]+", kinds)
    hook["kinds"] = [k for k in NOTIF_KEYS if k in {str(x).strip() for x in kinds}]

    em = cfg.get("email") or {}
    cfg["email"] = em
    em["enabled"] = bool(em.get("enabled", False))
    em["host"] = str(em.get("host") or "").strip()
    em["port"] = _as_int(em.get("port", 587), 587, 1)
    em["user"] = str(em.get("user") or "").strip()
    em["password"] = str(em.get("password") or "")
    em["from"] = str(em.get("from") or em.get("sender") or "").strip()
    em.pop("sender", None)
    to = em.get("to") or []
    if isinstance(to, str):
        to = re.split(r"[,;\s]+", to)
    em["to"] = [str(x).strip() for x in to if str(x).strip()]
    em["tls"] = bool(em.get("tls", True))
    em["ssl"] = bool(em.get("ssl", False))

    cfg["check_interval"] = _as_int(cfg.get("check_interval", 10), 10, 2)
    cfg["fail_threshold"] = _as_int(cfg.get("fail_threshold", 3), 3, 1)
    cfg["workers"] = _as_int(cfg.get("workers", 100), 100, 1)
    cfg["check_timeout_seconds"] = _as_range(
        cfg.get("check_timeout_seconds", 3), 3, 0.5, 30)
    cfg["events_retention_days"] = _as_int(cfg.get("events_retention_days", 30), 30, 1)
    cfg["heartbeat_hour"] = _norm_hour(cfg.get("heartbeat_hour", 8))

    dbc = cfg.get("database") or {}
    cfg["database"] = dbc
    dbc["driver"] = ("postgres" if str(dbc.get("driver") or "sqlite").lower()
                     in ("postgres", "postgresql", "pg") else "sqlite")
    dbc["sqlite_path"] = str(dbc.get("sqlite_path") or os.path.join(BASE, "nabd.db"))
    pg = dbc.get("postgres") or {}
    dbc["postgres"] = pg
    pg["host"] = str(pg.get("host") or "127.0.0.1")
    pg["port"] = _as_int(pg.get("port", 5432), 5432, 1)
    pg["dbname"] = str(pg.get("dbname") or "nabd")
    pg["user"] = str(pg.get("user") or "nabd")
    pg["password"] = str(pg.get("password") or "")
    pg["sslmode"] = str(pg.get("sslmode") or "prefer")
    pg["bin_dir"] = str(pg.get("bin_dir") or "")
    wd = pg.get("watchdog")
    pg["watchdog"] = (bool(wd.get("enabled", True)) if isinstance(wd, dict)
                      else (wd is None or bool(wd)))
    pg["watchdog_seconds"] = _as_int(pg.get("watchdog_seconds", 15), 15, 5)
    pg["data_dir"] = str(pg.get("data_dir") or "")
    pg["log_file"] = str(pg.get("log_file") or "")
    pg["pool_size"] = _as_int(pg.get("pool_size", 8), 8, 1)
    bk = dbc.get("backup") or {}
    dbc["backup"] = bk
    bk["enabled"] = bool(bk.get("enabled", True))
    bk["interval_hours"] = _as_int(bk.get("interval_hours", 6), 6, 1)
    bk["keep_daily"] = _as_int(bk.get("keep_daily", 7), 7, 1)
    bk["keep_weekly"] = _as_int(bk.get("keep_weekly", 4), 4, 0)
    bk["keep_monthly"] = _as_int(bk.get("keep_monthly", 3), 3, 0)
    bk["dir"] = str(bk.get("dir") or "backups")
    bk["external"] = str(bk.get("external") or "")
    bk["external_keep"] = _as_int(bk.get("external_keep", 30), 30, 0)
    return cfg


def apply_runtime_config(cfg):
    """يطبّق الإعدادات فوراً على العاملين في الخلفية دون إعادة تشغيل."""
    global TOKEN, CHATS, TOKEN_OK, TG_ON, INTERVAL, THRESH, WORKERS, PROBE_TIMEOUT
    global PING_TRACKER, EVENTS_KEEP_DAYS, HB_HOUR
    global DASH_PW, VIEWER_PW, OPERATOR_PW, MFA_SECRET, DASH_HOST, DASH_PORT, LIVE_SECONDS, DISC, SCAN, _DR, DISC_ON, NOTIF
    global AUTH_MAX_FAILS, AUTH_BLOCK_SECONDS
    global SNMP, SNMP_ON, EMAIL, METRICS, METRICS_ON, METRICS_STEP, METRICS_KEEP_DAYS
    global METRICS_ROLLUP_ON, METRICS_ROLLUP_KEEP_DAYS, RETENTION, WEBHOOK
    cfg = _normalize_config(cfg)
    bk = cfg["database"]["backup"]
    DBM.backup_cfg.update({k: bk[k] for k in
                           ("enabled", "interval_hours", "keep_daily",
                            "keep_weekly", "keep_monthly")})
    _bdir = str(bk.get("dir") or "backups")
    DBM.backup_dir = (_bdir if os.path.isabs(_bdir)
                      else os.path.join(BASE, _bdir))
    DBM.backup_cfg["dir"] = _bdir
    DBM.backup_cfg["external_keep"] = bk["external_keep"]
    DBM.external_dir = bk["external"]
    pg = cfg["database"].get("postgres") or {}
    DBM.watchdog["enabled"] = bool(pg.get("watchdog", True))
    DBM.watchdog["interval"] = _as_int(pg.get("watchdog_seconds", 15), 15, 5)
    DBM.watchdog["data_dir"] = str(pg.get("data_dir") or
                                   os.environ.get("NABD_PG_DATA") or "")
    DBM.watchdog["log_file"] = str(pg.get("log_file") or "")
    DBM.set_pool_size(pg.get("pool_size", 8))
    tg = cfg["telegram"]
    TOKEN = os.environ.get("NABD_TELEGRAM_TOKEN", "").strip() or str(tg.get("token") or "").strip()
    CHATS = list(tg.get("chat_ids") or [])
    TOKEN_OK = bool(TOKEN) and not TOKEN.startswith("PUT_")
    TG_ON = TOKEN_OK and bool(CHATS) and not any(c.startswith("PUT_") for c in CHATS)
    INTERVAL = cfg["check_interval"]
    THRESH = cfg["fail_threshold"]
    WORKERS = cfg["workers"]
    PROBE_TIMEOUT = cfg["check_timeout_seconds"]
    if PING_TRACKER is not None:
        PING_TRACKER.threshold = THRESH
    EVENTS_KEEP_DAYS = cfg["events_retention_days"]
    HB_HOUR = cfg["heartbeat_hour"]
    dash = cfg["dashboard"]
    old_passwords = (DASH_PW, VIEWER_PW, OPERATOR_PW)
    DASH_PW = os.environ.get("NABD_DASH_PASSWORD", "") or str(dash.get("password") or "")
    VIEWER_PW = os.environ.get("NABD_VIEWER_PASSWORD", "") or str(dash.get("viewer_password") or "")
    OPERATOR_PW = os.environ.get("NABD_OPERATOR_PASSWORD", "") or str(dash.get("operator_password") or "")
    MFA_SECRET = os.environ.get("NABD_MFA_SECRET", "") or str(dash.get("mfa_secret") or "")
    if (DASH_PW, VIEWER_PW, OPERATOR_PW) != old_passwords:
        SESSIONS.clear()
    DASH_HOST = str(dash.get("host") or "127.0.0.1")
    DASH_PORT = _as_int(dash.get("port", 8080), 8080, 1)
    AUTH_MAX_FAILS = _as_int(dash.get("auth_max_fails", 6), 6, 3)
    AUTH_BLOCK_SECONDS = _as_int(dash.get("auth_block_seconds", 300), 300, 30)
    with AUTH_FAIL_LOCK:
        AUTH_FAILS.clear()
    LIVE_SECONDS = _as_int(dash.get("live_seconds", 5), 5, 2)
    DISC = cfg["discover"]
    SCAN = cfg["scan"]
    _DR = DISC["router"]
    DISC_ON = (bool(_DR.get("host")) and bool(_DR.get("password"))
               and not str(_DR.get("password")).startswith("PUT_"))
    old_snmp = SNMP if isinstance(SNMP, dict) else {}
    new_snmp = cfg["snmp"]
    if (old_snmp.get("community") != new_snmp.get("community") or
            old_snmp.get("port") != new_snmp.get("port")):
        with SNMP_LOCK:
            SNMP_PREV.clear()
    SNMP = new_snmp
    SNMP_ON = bool(SNMP.get("enabled", True))
    EMAIL = cfg["email"]
    WEBHOOK = cfg["webhook"]
    METRICS = cfg["metrics"]
    METRICS_ON = bool(METRICS.get("enabled", True))
    METRICS_STEP = _as_int(METRICS.get("sample_seconds", 60), 60, 10)
    METRICS_ROLLUP_ON = bool(METRICS.get("rollup_enabled", True))
    METRICS_KEEP_DAYS = _as_int(METRICS.get("keep_days", 7), 7, 1)
    if METRICS_ROLLUP_ON:
        METRICS_KEEP_DAYS = min(METRICS_KEEP_DAYS, 7)
    METRICS_ROLLUP_KEEP_DAYS = _as_int(METRICS.get("rollup_keep_days", 90), 90, 1)
    RETENTION = RetentionPolicy(METRICS_KEEP_DAYS, METRICS_ROLLUP_KEEP_DAYS,
                                enabled=METRICS_ROLLUP_ON)
    NOTIF = dict(cfg["notifications"])
    with CFG_LOCK:
        CFG.clear()
        CFG.update(cfg)


def config_for_save():
    with CFG_LOCK:
        return _normalize_config(CFG)


def save_config_file(cfg):
    _backup(CONFIG_PATH)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(render_config(_normalize_config(cfg)))
    os.replace(tmp, CONFIG_PATH)

LOCK = threading.Lock()
DEVS = {}
NET = {"state": "unknown", "since": time.time(), "down_at": None, "probes": 0, "probes_up": 0, "ready": False}
LAST_CYCLE = {"at": 0.0, "duration": 0.0}
STATUS_REV = 0
STATUS_COND = threading.Condition()


def bump_status():
    global STATUS_REV
    with STATUS_COND:
        STATUS_REV += 1
        STATUS_COND.notify_all()
OUTQ = queue.Queue()
STARTED_AT = time.time()
RTT_RE = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)
TG_MAX_QUEUE = 500
TG_MAX_PENDING = 500


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"[{now_str()}] {msg}", flush=True)


def fmt_dur(sec):
    try:
        sec = max(0, int(sec))
    except (TypeError, ValueError):
        sec = 0
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d} يوم و {h} ساعة"
    if h:
        return f"{h} ساعة و {m} دقيقة"
    if m:
        return f"{m} دقيقة"
    return f"{s} ثانية"


def valid_ip(value):
    try:
        ipaddress.IPv4Address(str(value))
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def lan_ips():
    ips = set()
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not ip.startswith("127.") and not ip.startswith("169.254."):
                ips.add(ip)
    except OSError:
        pass
    return sorted(ips)


# ---------------------------------------------------------------- قاعدة البيانات
def db_exec(sql, args=()):
    """ينفّذ استعلاماً على المحرك المضبوط (SQLite أو PostgreSQL)."""
    return DBM.query(sql, args)


def db_execmany(sql, rows):
    return DBM.executemany(sql, rows)


def prune_events():
    cutoff = time.time() - EVENTS_KEEP_DAYS * 86400
    try:
        db_exec("DELETE FROM events WHERE ts < ?", (cutoff,))
        db_exec("DELETE FROM incidents WHERE ended IS NOT NULL AND ended < ?", (cutoff,))
        db_exec("DELETE FROM wifi_clients WHERE last_seen < ?", (cutoff,))
        db_exec("DELETE FROM audit_log WHERE ts < ?", (cutoff,))
        # ننسى غير المعروف الذي لم يعد له أثر، ونُبقي ما سمّاه المستخدم
        db_exec("DELETE FROM known_macs WHERE known=0 AND first_seen < ? "
                "AND mac NOT IN (SELECT mac FROM wifi_clients)", (cutoff,))
    except Exception as e:
        log(f"تعذر تنظيف الأحداث القديمة: {e}")


def prune_samples():
    """يضغط القديم إلى متوسطات ساعية ثم ينظف السجلات المساندة."""
    cutoff = time.time() - METRICS_KEEP_DAYS * 86400
    try:
        if METRICS_ROLLUP_ON and RETENTION is not None:
            RETENTION.compact(DBM)
        else:
            db_exec("DELETE FROM samples WHERE ts < ?", (cutoff,))
            db_exec("DELETE FROM sensor_samples WHERE ts < ?", (cutoff,))
        db_exec("DELETE FROM alert_acks WHERE at < ?", (cutoff,))
        db_exec("DELETE FROM maintenance WHERE until < ?", (time.time() - 86400,))
        db_exec("DELETE FROM maintenance_log WHERE ended < ?", (cutoff,))
    except Exception as e:
        log(f"تعذر تنظيف سجل القياسات: {e}")


def init_db():
    try:
        if not DBM.ensure_schema():
            log(f"تعذر تهيئة قاعدة البيانات: {DBM._schema_error}")
            return
        prune_events()
        prune_samples()
        log(f"قاعدة البيانات: {DBM.driver} — {DBM.status().get('version', '')}")
    except Exception as e:
        log(f"تعذر تهيئة قاعدة البيانات: {e}")


def log_event(ts, name, ip, etype):
    try:
        db_exec("INSERT INTO events VALUES (?,?,?,?)", (ts, name, ip, etype))
    except Exception as e:
        log(f"خطأ في قاعدة البيانات: {e}")


# ---------------------------------------------------------------- القياسات وSLA
def record_samples(force=False):
    """يحفظ نقطة قياس لكل جهاز في SQLite (ping + SNMP) كل METRICS_STEP ثانية."""
    global LAST_SAMPLE
    if not METRICS_ON:
        return 0
    now = time.time()
    if not force and now - LAST_SAMPLE < METRICS_STEP:
        return 0
    LAST_SAMPLE = now
    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    with SNMP_LOCK:
        states = {n: dict(s) for n, s in SNMP_STATE.items() if s.get("ok")}
    rows = []
    for d in devs:
        st = states.get(d["name"]) or {}
        sm = st.get("summary") or {}
        up = d.get("raw") == "up"
        rows.append((
            now, d["name"], d.get("rtt") if up else None,
            sm.get("cpu"), sm.get("mem_pct"), sm.get("in_bps"), sm.get("out_bps"),
            sm.get("ports_up"), sm.get("ports"),
        ))
    if not rows:
        return 0
    try:
        return SAMPLE_STORE.append_rows(rows) or len(rows)
    except Exception as e:
        log(f"تعذر حفظ القياسات: {e}")
        return 0


SAMPLE_RANGES = {"1h": 3600, "6h": 21600, "24h": 86400,
                 "7d": 604800, "30d": 2592000, "90d": 7776000}

# تفاصيل حديثة + متوسطات ساعية قديمة في استعلام واحد شفاف للمحركين.
SAMPLE_SOURCE = (
    "(SELECT ts, name, rtt, cpu, mem, in_bps, out_bps, ports_up, ports_total "
    " FROM samples WHERE ts >= ? "
    " UNION ALL "
    " SELECT ts, name, rtt, cpu, mem, in_bps, out_bps, ports_up, ports_total "
    " FROM sample_hourly WHERE ts >= ? AND ts < ?)"
)


def metrics_series(name, range_key="24h", max_points=240):
    seconds = SAMPLE_RANGES.get(range_key)
    if not seconds:
        return None
    now = time.time()
    since = now - seconds
    raw_cutoff = now - METRICS_KEEP_DAYS * 86400
    step = max(METRICS_STEP, int(seconds / max_points))
    rows = db_exec(
        f"""SELECT CAST(s.ts/? AS INTEGER)*?, AVG(s.rtt), AVG(s.cpu), AVG(s.mem),
                  AVG(s.in_bps), AVG(s.out_bps),
                  SUM(CASE WHEN s.rtt IS NOT NULL THEN 1 ELSE 0 END), COUNT(*)
           FROM {SAMPLE_SOURCE} s WHERE s.name=? GROUP BY 1 ORDER BY 1""",
        (step, step, since, since, raw_cutoff, name))
    series = []
    for r in rows:
        series.append([int(r[0]),
                       None if r[1] is None else round(r[1], 2),
                       None if r[2] is None else round(r[2], 1),
                       None if r[3] is None else round(r[3], 1),
                       None if r[4] is None else round(r[4], 1),
                       None if r[5] is None else round(r[5], 1),
                       int(r[6] or 0), int(r[7] or 0)])
    total = sum(p[7] for p in series)
    up = sum(p[6] for p in series)
    pcts = [p[2] for p in series if p[2] is not None]
    mems = [p[3] for p in series if p[3] is not None]
    summary = {
        "samples": total,
        "up": up,
        "pct": round(up * 100.0 / total, 2) if total else None,
        "avg_cpu": round(sum(pcts) / len(pcts), 1) if pcts else None,
        "avg_mem": round(sum(mems) / len(mems), 1) if mems else None,
        "peak_in": max([p[4] for p in series if p[4] is not None] or [0]),
        "peak_out": max([p[5] for p in series if p[5] is not None] or [0]),
    }
    return {"name": name, "range": range_key, "since": since, "until": now,
            "step": step, "series": series, "summary": summary}


def sla_report(range_key="24h"):
    seconds = SAMPLE_RANGES.get(range_key)
    if not seconds:
        return None
    now = time.time()
    since = now - seconds
    raw_cutoff = now - METRICS_KEEP_DAYS * 86400
    stats = {}
    for r in db_exec(
            f"""SELECT s.name, COUNT(*),
                      SUM(CASE WHEN s.rtt IS NOT NULL THEN 1 ELSE 0 END),
                      AVG(CASE WHEN s.rtt IS NOT NULL THEN s.rtt END),
                      AVG(s.cpu), AVG(s.mem), MAX(s.in_bps), MAX(s.out_bps),
                      MIN(s.ts), MAX(s.ts)
               FROM {SAMPLE_SOURCE} s
               WHERE NOT EXISTS (
                   SELECT 1 FROM maintenance_log m
                   WHERE m.name=s.name AND s.ts BETWEEN m.started AND m.ended)
               GROUP BY s.name""", (since, since, raw_cutoff)):
        stats[r[0]] = {
            "samples": r[1] or 0, "up_samples": r[2] or 0,
            "avg_rtt": None if r[3] is None else round(r[3], 1),
            "avg_cpu": None if r[4] is None else round(r[4], 1),
            "avg_mem": None if r[5] is None else round(r[5], 1),
            "peak_in": r[6] or 0, "peak_out": r[7] or 0,
            "first": r[8], "last": r[9],
        }
    outages = {}
    for r in db_exec(
            f"""SELECT name, SUM(CASE WHEN up=0 AND prev=1 THEN 1 ELSE 0 END)
               FROM (SELECT s.name, s.ts,
                            CASE WHEN s.rtt IS NOT NULL THEN 1 ELSE 0 END up,
                            LAG(CASE WHEN s.rtt IS NOT NULL THEN 1 ELSE 0 END)
                              OVER (PARTITION BY s.name ORDER BY s.ts) prev
                     FROM {SAMPLE_SOURCE} s
                     WHERE NOT EXISTS (
                         SELECT 1 FROM maintenance_log m
                         WHERE m.name=s.name AND s.ts BETWEEN m.started AND m.ended))
                     AS outage_rows
               WHERE prev=1 AND up=0 GROUP BY name""", (since, since, raw_cutoff)):
        outages[r[0]] = int(r[1] or 0)
    days = {}
    for r in db_exec(
            f"""SELECT s.name, CAST((? - s.ts)/86400 AS INTEGER) d, COUNT(*),
                      SUM(CASE WHEN s.rtt IS NOT NULL THEN 1 ELSE 0 END)
               FROM {SAMPLE_SOURCE} s
               WHERE NOT EXISTS (
                   SELECT 1 FROM maintenance_log m
                   WHERE m.name=s.name AND s.ts BETWEEN m.started AND m.ended)
               GROUP BY s.name, d""", (now, since, since, raw_cutoff)):
        days.setdefault(r[0], {})[int(r[1])] = (r[3] or 0) * 100.0 / (r[2] or 1)
    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    out = []
    total_samples = total_up = 0
    for d in devs:
        st = stats.get(d["name"])
        maint = round(maintenance_seconds(d["name"], since, now), 1)
        if not st or not st["samples"]:
            out.append({"name": d["name"], "ip": d["ip"], "kind": d["kind"],
                        "group": d["group"], "eff": d["eff"], "samples": 0,
                        "pct": None, "avg_rtt": None, "outages": 0,
                        "downtime": 0, "mttr": None, "avg_cpu": None,
                        "avg_mem": None, "peak_in": 0, "peak_out": 0,
                        "maintenance": maint, "days": []})
            continue
        pct = st["up_samples"] * 100.0 / st["samples"]
        span = max(0.0, (st["last"] or now) - (st["first"] or now))
        span = min(seconds, span + METRICS_STEP) if st["samples"] > 1 else 0
        covered = maintenance_seconds(d["name"], st["first"] or since, st["last"] or now)
        span = max(0.0, span - covered)
        down = span * (1 - pct / 100.0)
        oc = outages.get(d["name"], 0)
        total_samples += st["samples"]
        total_up += st["up_samples"]
        mtbf = round((span - down) / oc, 0) if oc else (round(span, 0) if span > 0 else None)
        out.append({
            "name": d["name"], "ip": d["ip"], "kind": d["kind"], "group": d["group"],
            "eff": d["eff"], "samples": st["samples"], "pct": round(pct, 2),
            "avg_rtt": st["avg_rtt"], "outages": oc,
            "downtime": round(down, 0),
            "mttr": round(down / oc, 0) if oc else None,
            "mtbf": mtbf,
            "avg_cpu": st["avg_cpu"], "avg_mem": st["avg_mem"],
            "peak_in": st["peak_in"], "peak_out": st["peak_out"],
            "maintenance": maint,
            "days": [{"d": k, "pct": round(v, 1)}
                     for k, v in sorted(days.get(d["name"], {}).items()) if k < 90],
        })
    out.sort(key=lambda x: (x["pct"] if x["pct"] is not None else 101, x["name"]))
    monitored = [x for x in out if x["samples"]]
    top_down = sorted([x for x in monitored if x["outages"] or x["downtime"]],
                      key=lambda x: (-x["outages"], -x["downtime"], x["name"]))[:10]
    total_downtime = round(sum(x["downtime"] for x in out), 0)
    total_outages = sum(x["outages"] for x in out)
    return {
        "range": range_key, "since": since, "until": now,
        "summary": {
            "devices": len(out),
            "monitored": len(monitored),
            "pct": round(total_up * 100.0 / total_samples, 2) if total_samples else None,
            "outages": total_outages,
            "downtime": total_downtime,
            "mttr": round(total_downtime / total_outages, 0) if total_outages else None,
            "mtbf": (round(sum((x["mtbf"] or 0) for x in monitored if x["mtbf"]) / max(1, sum(1 for x in monitored if x["mtbf"])), 0)
                    if any(x["mtbf"] for x in monitored) else None),
            "maintenance": round(sum(x["maintenance"] for x in out), 1),
        },
        "top_down": [{"name": x["name"], "ip": x["ip"], "group": x["group"],
                      "outages": x["outages"], "downtime": x["downtime"],
                      "mttr": x["mttr"], "mtbf": x["mtbf"], "pct": x["pct"]}
                     for x in top_down],
        "devices": out,
    }


# ---------------------------------------------------------------- الصيانة والتنبيهات
def smart_summary(range_key="24h"):
    """ملخص ذكي: أجهزة متذبذبة، أسوأ زمن استجابة، تغيّرات جديدة، وأسوأ توفر."""
    seconds = SAMPLE_RANGES.get(range_key) or 86400
    since = time.time() - seconds
    rep = sla_report(range_key) or {}
    devs = [d for d in (rep.get("devices") or []) if d.get("samples")]
    flapping = sorted([d for d in devs if (d.get("outages") or 0) >= 2],
                      key=lambda x: (-x["outages"], x["name"]))[:8]
    slowest = sorted([d for d in devs if d.get("avg_rtt") is not None],
                     key=lambda x: -x["avg_rtt"])[:5]
    worst = [d for d in devs if d.get("pct") is not None][:5]   # sla_report يرتب تصاعدياً
    try:
        incs = db_exec("SELECT name, COUNT(*), SUM(CASE WHEN ended IS NULL THEN 1 ELSE 0 END) "
                       "FROM incidents WHERE started>=? GROUP BY name "
                       "ORDER BY COUNT(*) DESC LIMIT 8", (since,))
    except Exception:
        incs = []
    try:
        new_clients = int((db_exec("SELECT COUNT(*) FROM wifi_clients WHERE first_seen>=?",
                                   (since,)) or [[0]])[0][0] or 0)
    except Exception:
        new_clients = 0
    try:
        new_devices = int((db_exec("SELECT COUNT(*) FROM events WHERE ts>=? AND etype='new_device'",
                                   (since,)) or [[0]])[0][0] or 0)
    except Exception:
        new_devices = 0
    summary = rep.get("summary") or {}
    return {
        "range": range_key, "since": since, "at": time.time(),
        "pct": summary.get("pct"), "outages": summary.get("outages", 0),
        "downtime": summary.get("downtime", 0), "mttr": summary.get("mttr"),
        "monitored": summary.get("monitored", 0),
        "flapping": [{"name": d["name"], "outages": d["outages"], "pct": d["pct"]}
                     for d in flapping],
        "slowest": [{"name": d["name"], "avg_rtt": d["avg_rtt"],
                     "group": d["group"], "pct": d["pct"]} for d in slowest],
        "worst": [{"name": d["name"], "pct": d["pct"], "group": d["group"]}
                  for d in worst],
        "incidents": [{"name": r[0], "count": int(r[1] or 0),
                       "open": int(r[2] or 0)} for r in incs],
        "new_clients": new_clients, "new_devices": new_devices,
    }


def smart_summary_text(range_key="24h"):
    """نص قصير للملخص يصلح للتنبيهات اليومية/الأسبوعية."""
    s = smart_summary(range_key)
    label = SAMPLE_RANGES and {"24h": "24 ساعة", "7d": "7 أيام"}.get(range_key, range_key)
    out = [f"📊 ملخص {label}: التوفر " +
           ("—" if s["pct"] is None else f"{s['pct']}%") +
           f" · انقطاعات {s['outages']} · توقف {fmt_dur(s['downtime'])}"]
    if s["flapping"]:
        out.append("🔁 متذبذب: " + "، ".join(
            f"{x['name']} ({x['outages']})" for x in s["flapping"][:5]))
    if s["slowest"]:
        out.append("🐢 أبطأ استجابة: " + "، ".join(
            f"{x['name']} ({round(x['avg_rtt'])}ms)" for x in s["slowest"][:3]))
    if s["worst"]:
        out.append("📉 أسوأ توفر: " + "، ".join(
            f"{x['name']} ({x['pct']}%)" for x in s["worst"][:3]))
    if s["new_devices"] or s["new_clients"]:
        out.append(f"🆕 جديد: {s['new_devices']} جهاز · {s['new_clients']} متصل واي فاي")
    return "\n".join(out)

def maintenance_map():
    now = time.time()
    try:
        rows = db_exec("SELECT name, until FROM maintenance WHERE until > ?", (now,))
        return {r[0]: r[1] for r in rows}
    except Exception:
        return {}


def maintenance_until(name):
    try:
        rows = db_exec("SELECT until FROM maintenance WHERE name=?", (name,))
        return rows[0][0] if rows and rows[0][0] > time.time() else 0
    except Exception:
        return 0


def latest_maint_row(name):
    try:
        rows = db_exec("SELECT id, started, ended FROM maintenance_log "
                       "WHERE name=? ORDER BY started DESC LIMIT 1", (name,))
        return rows[0] if rows else None
    except Exception:
        return None


def set_maintenance(name, minutes):
    """يفعّل/يوقف الصيانة، ويسجّل نافذتها الزمنية لاستبعادها من تقارير SLA."""
    minutes = _as_int(minutes, 0, 0)
    now = time.time()
    try:
        rows = db_exec("SELECT until FROM maintenance WHERE name=?", (name,))
        old_until = rows[0][0] if rows else 0
    except Exception:
        old_until = 0
    if minutes <= 0:
        db_exec("DELETE FROM maintenance WHERE name=?", (name,))
        row = latest_maint_row(name)
        if row and (row[2] or 0) > now:
            db_exec("UPDATE maintenance_log SET ended=? WHERE id=?",
                    (max(now, row[1]), row[0]))
        return 0
    until = now + min(minutes, 60 * 24 * 60) * 60
    db_exec("INSERT OR REPLACE INTO maintenance VALUES (?,?)", (name, until))
    row = latest_maint_row(name) if old_until > now else None
    if row and (row[2] or 0) > now:
        db_exec("UPDATE maintenance_log SET ended=? WHERE id=?", (until, row[0]))
    else:
        db_exec("INSERT INTO maintenance_log(name, started, ended) VALUES (?,?,?)",
                (name, now, until))
    return until


MAINT_SCHED_DONE = {}


def apply_maintenance_schedules(now=None):
    """يفعّل نوافذ الصيانة الأسبوعية المتكررة عند حلول وقتها.

    النطاق: اسم جهاز، أو "group:اسم المجموعة" لكل أجهزتها. تُسجَّل النافذة في
    maintenance_log أيضاً حتى تُستبعد من تقارير SLA بأثر رجعي.
    """
    now = now or time.time()
    try:
        rows = db_exec("SELECT id, scope, weekday, start_min, duration_min "
                       "FROM maintenance_schedule WHERE enabled=1")
    except Exception:
        return 0
    if not rows:
        return 0
    dt = datetime.fromtimestamp(now)
    applied = 0
    for sid, scope, weekday, start_min, duration_min in rows:
        try:
            if int(weekday) != dt.weekday():
                continue
            midnight = dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
            start = midnight + int(start_min) * 60
            end = start + max(5, int(duration_min)) * 60
        except (TypeError, ValueError):
            continue
        if not (start <= now < end):
            continue
        if MAINT_SCHED_DONE.get(sid) == start:
            continue
        scope = str(scope or "")
        with LOCK:
            if scope.startswith("group:"):
                group = scope[6:]
                names = [d["name"] for d in DEVS.values()
                         if (d.get("group") or "") == group]
            else:
                names = [scope] if scope in DEVS else []
        for name in names:
            if end <= maintenance_until(name):
                continue
            try:
                db_exec("INSERT OR REPLACE INTO maintenance VALUES (?,?)", (name, end))
                db_exec("INSERT INTO maintenance_log(name, started, ended) VALUES (?,?,?)",
                        (name, start, end))
            except Exception as e:
                log(f"تعذر تفعيل صيانة مجدولة لـ {name}: {e}")
                continue
            with LOCK:
                ip = (DEVS.get(name) or {}).get("ip", "-")
            log_event(now, name, ip, "maintenance_on")
            applied += 1
        MAINT_SCHED_DONE[sid] = start
    if applied:
        log(f"بدأت صيانة مجدولة لـ {applied} جهاز")
        bump_status()
    return applied


def maintenance_windows(name, since, until=None):
    """نوافذ الصيانة التي تقاطع الفترة المطلوبة، داخل حدودها."""
    until = time.time() if until is None else until
    if until <= since:
        return []
    try:
        rows = db_exec("SELECT started, ended FROM maintenance_log "
                       "WHERE name=? AND ended>? AND started<?", (name, since, until))
    except Exception:
        return []
    out = []
    for start, end in rows:
        a, b = max(start, since), min(end, until)
        if b > a:
            out.append((a, b))
    return out


def maintenance_seconds(name, since, until=None):
    return sum(b - a for a, b in maintenance_windows(name, since, until))


def suppressed(name):
    """يتخطى الإشعارات أثناء وضع الصيانة."""
    return maintenance_until(name) > time.time()


ACK_STATUSES = {"acknowledged": "تم الاستلام", "in_progress": "جارٍ المعالجة", "resolved": "تم الحل"}


def ack_alert(key, ack=True, status="acknowledged", note="", name=""):
    key = str(key or "").strip()
    if not key:
        return False
    if not ack:
        db_exec("DELETE FROM alert_acks WHERE key=?", (key,))
        return True
    status = str(status or "acknowledged").strip().lower()
    if status not in ACK_STATUSES:
        status = "acknowledged"
    note = str(note or "").strip()[:500]
    name = str(name or "").strip()[:200]
    now = time.time()
    try:
        db_exec("INSERT OR REPLACE INTO alert_acks VALUES (?,?,?,?,?,?)",
                (key, name, status, note, now, now))
    except Exception:
        # توافق مع قواعد بيانات قديمة جداً
        db_exec("INSERT OR REPLACE INTO alert_acks(key,name,at) VALUES (?,?,?)", (key, name, now))
    return True


# ---------------------------------------------------------------- الأجهزة
def _dev_num(row, key, default=0.0):
    try:
        value = float(str(row.get(key) or "").strip())
        return value if value == value and abs(value) != float("inf") else default
    except (TypeError, ValueError):
        return default


def parse_sensors(value, strict=False):
    """يقرأ مستشعرات SNMP المخصصة من JSON ويتجاهل الإدخالات غير الصالحة.

    في وضع strict يُبلّغ عن الخطأ بدل تجاهله، حتى تظهر رسالة واضحة في اللوحة
    عندما يُدخل المستخدم OID أو اسماً غير صالحاً.
    """
    def bad(message):
        if strict:
            raise ValueError(message)
        log("تنبيه: " + message + " — تم تجاهل المستشعرات غير الصالحة")
        return []

    def skip(message):
        if strict:
            raise ValueError(message)
        log("تنبيه: " + message + " — تم تجاهل هذا المستشعر")

    if isinstance(value, list):
        raw = value
    else:
        text = str(value or "").strip()
        if not text:
            return []
        try:
            raw = json.loads(text)
        except (TypeError, ValueError):
            return bad("تعذّر قراءة مستشعرات SNMP (JSON غير صالح)")
    if not isinstance(raw, list):
        return bad("مستشعرات SNMP يجب أن تكون قائمة")
    if len(raw) > 16:
        skip("عدد المستشعرات يتجاوز 16 — سيُحتفظ بالستة عشر الأولى")

    def number(item, key, default=0.0):
        value = item.get(key, default)
        if value is None or str(value).strip() == "":
            return default
        try:
            v = float(value)
        except (TypeError, ValueError):
            skip(f"قيمة غير صالحة في «{key}» للمستشعر: {value}")
            return default
        return v if v == v and abs(v) != float("inf") else default

    out, seen = [], set()
    for index, item in enumerate(raw[:16], 1):
        if not isinstance(item, dict):
            skip(f"المستشعر رقم {index} غير صالح")
            continue
        oid = str(item.get("oid") or "").strip().strip(".")
        if not re.fullmatch(r"\d+(?:\.\d+){2,}", oid):
            skip(f"OID غير صالح في المستشعر رقم {index}: {oid or 'فارغ'}")
            continue
        name = str(item.get("name") or "").strip()[:40]
        if not name:
            skip(f"اسم المستشعر رقم {index} فارغ")
            continue
        if name.lower() in seen:
            skip(f"اسم المستشعر «{name}» مكرر")
            continue
        seen.add(name.lower())
        out.append({"oid": oid, "name": name,
                    "unit": str(item.get("unit") or "").strip()[:12],
                    "warn": number(item, "warn"), "crit": number(item, "crit"),
                    "scale": number(item, "scale", 1.0) or 1.0,
                    "low": bool(item.get("low", False))})
    return out


def dev_settings(row):
    """العتبات الخاصة بالجهاز؛ القيمة الفارغة تعني استخدام الإعداد العام."""
    def integer(key):
        value = _dev_num(row, key, None)
        return None if value is None else int(value)

    return {
        "cpu_warn": integer("cpu_warn"),
        "mem_warn": integer("mem_warn"),
        "rtt_warn": _dev_num(row, "rtt_warn", None),
        "sfp_rx_min": _dev_num(row, "sfp_rx_min", None),
        "sensors": parse_sensors(row.get("sensors")),
    }


def make_dev(row):
    return {
        "name": row["name"],
        "ip": row["ip"],
        "kind": (row.get("kind") or "device").strip() or "device",
        "parent": (row.get("parent") or "").strip(),
        "parent_port": (row.get("parent_port") or "").strip(),
        "group": (row.get("group") or "عام").strip() or "عام",
        "fails": 0,
        "raw": "unknown",
        "eff": "unknown",
        "since": time.time(),
        "down_at": None,
        "alerted": False,
        "rtt": None,
        "last_ok": None,
        "ports": [],
        "ports_at": None,
        "snmp": (row.get("snmp") or "").strip().lower(),
        "snmp_community": (row.get("snmp_community") or "").strip(),
        "profile": (row.get("profile") or "auto").strip().lower() or "auto",
        "limits": dev_settings(row),
    }


def load_devices():
    devs = {}
    if not os.path.exists(DEVICES_PATH):
        log(f"تحذير: لم أجد {DEVICES_PATH}")
        return devs
    try:
        f = open(DEVICES_PATH, encoding="utf-8-sig", newline="")
    except OSError as e:
        log(f"تعذر فتح devices.csv: {e}")
        return devs

    with f:
        reader = csv.DictReader(f)
        fields = [str(x).strip().lower() for x in (reader.fieldnames or [])]
        if "name" not in fields or "ip" not in fields:
            log("تحذير: devices.csv يجب أن يحتوي على العمودين name و ip")
            return devs
        for line_no, row in enumerate(reader, start=2):
            row = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
            name = (row.get("name") or "").strip()
            ip = (row.get("ip") or "").strip()
            if not name or name.startswith("#") or not ip:
                continue
            if not valid_ip(ip):
                log(f"تحذير: عنوان غير صالح في devices.csv السطر {line_no}: {ip} ({name})")
                continue
            if name in devs:
                log(f"تحذير: الاسم مكرر في devices.csv وتم تجاهل السطر {line_no}: {name}")
                continue
            d = make_dev(row)
            if d["parent"] == name:
                d["parent"] = ""
            devs[name] = d
    return devs


# ---------------------------------------------------------------- إدارة ملف الأجهزة
CSV_FIELDS = ("name", "ip", "kind", "parent", "group", "snmp",
              "snmp_community", "profile", "cpu_warn", "mem_warn",
              "rtt_warn", "sfp_rx_min", "sensors", "parent_port")
CSV_LOCK = threading.RLock()


def _read_csv_rows():
    """يقرأ devices.csv مع الحفاظ على أي أعمدة إضافية أضافها المستخدم."""
    if not os.path.exists(DEVICES_PATH):
        return [], list(CSV_FIELDS)
    try:
        with open(DEVICES_PATH, encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            fields = []
            for fld in (reader.fieldnames or []):
                key = str(fld).strip().lower()
                if key and key not in fields:
                    fields.append(key)
            for need in CSV_FIELDS:
                if need not in fields:
                    fields.append(need)
            rows = []
            for row in reader:
                clean = {}
                for k, v in row.items():
                    if k is None:
                        continue
                    clean[str(k).strip().lower()] = "" if v is None else str(v).strip()
                if any(clean.values()):
                    rows.append(clean)
            return rows, fields
    except (OSError, csv.Error) as e:
        log(f"تعذر قراءة devices.csv: {e}")
        return [], list(CSV_FIELDS)


def _write_csv_rows(rows, fields=None):
    """كتابة آمنة: ملف مؤقت ثم استبدال، حتى لا يتلف devices.csv عند الانقطاع."""
    fields = [str(x).strip().lower() for x in (fields or CSV_FIELDS)]
    for need in CSV_FIELDS:
        if need not in fields:
            fields.append(need)
    tmp = DEVICES_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for row in rows:
            w.writerow({k: row.get(k, "") for k in fields})
    os.replace(tmp, DEVICES_PATH)


def _backup(path):
    if not os.path.exists(path):
        return None
    dest = path + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        shutil.copy2(path, dest)
        return dest
    except OSError as e:
        log(f"تعذر إنشاء نسخة احتياطية لـ {os.path.basename(path)}: {e}")
        return None


def normalize_device(data):
    """يتحقق من بيانات جهاز قادمة من اللوحة أو الإعداد التفاعلي."""
    name = str(data.get("name") or "").strip()
    ip = str(data.get("ip") or "").strip()
    kind = str(data.get("kind") or "device").strip() or "device"
    parent = str(data.get("parent") or "").strip()
    group = str(data.get("group") or "").strip() or "عام"
    snmp_mode = str(data.get("snmp") or "").strip().lower()
    if snmp_mode not in ("", "auto", "on", "off", "1", "0", "yes", "no", "true", "false"):
        snmp_mode = "auto"
    if snmp_mode in ("1", "yes", "true", "on"):
        snmp_mode = "on"
    elif snmp_mode in ("0", "no", "false", "off"):
        snmp_mode = "off"
    community = str(data.get("snmp_community") or "").strip()
    profile = str(data.get("profile") or "auto").strip().lower() or "auto"
    if profile not in ("auto", "mikrotik", "routeros", "ubiquiti", "ubnt", "generic"):
        profile = "auto"
    if not name:
        raise ValueError("اكتب اسم الجهاز")
    if len(name) > 64:
        raise ValueError("اسم الجهاز طويل جداً (64 حرفاً كحد أقصى)")
    if not valid_ip(ip):
        raise ValueError("عنوان IP غير صالح")
    if len(kind) > 32 or len(group) > 64 or len(parent) > 64:
        raise ValueError("قيمة طويلة جداً")
    if len(community) > 64:
        raise ValueError("اسم مجتمع SNMP طويل جداً")
    if parent == name:
        raise ValueError("لا يمكن أن يتبع الجهاز نفسه")

    def threshold(key, label, low, high, as_float=False):
        raw = str(data.get(key) or "").strip()
        if not raw:
            return ""
        try:
            value = float(raw) if as_float else int(raw)
        except (TypeError, ValueError):
            raise ValueError(f"{label}: اكتب رقماً صحيحاً")
        if value != value or abs(value) == float("inf"):
            raise ValueError(f"{label}: قيمة غير صالحة")
        if not low <= value <= high:
            raise ValueError(f"{label}: يجب أن يكون بين {low} و {high}")
        return value

    sensors = parse_sensors(data.get("sensors"), strict=True)
    for s in sensors:
        if s["warn"] and s["crit"]:
            if s["low"] and s["crit"] > s["warn"]:
                raise ValueError(f"حد الخطر في «{s['name']}» يجب أن يكون أقل من حد التحذير")
            if not s["low"] and s["crit"] < s["warn"]:
                raise ValueError(f"حد الخطر في «{s['name']}» يجب أن يكون أكبر من حد التحذير")
    sensors_text = (json.dumps(sensors, ensure_ascii=False, separators=(",", ":"))
                    if sensors else "")

    parent_port = str(data.get("parent_port") or "").strip()[:64] if parent else ""

    return {"name": name, "ip": ip, "kind": kind, "parent": parent, "group": group,
            "parent_port": parent_port,
            "snmp": snmp_mode, "snmp_community": community, "profile": profile,
            "cpu_warn": threshold("cpu_warn", "حد CPU", 1, 100),
            "mem_warn": threshold("mem_warn", "حد الذاكرة", 1, 100),
            "rtt_warn": threshold("rtt_warn", "حد التأخير", 1, 600000, True),
            "sfp_rx_min": threshold("sfp_rx_min", "حد SFP", -60, 10, True),
            "sensors": sensors_text}


def add_device(data):
    row = normalize_device(data)
    with LOCK:
        for d in DEVS.values():
            if d["name"].lower() == row["name"].lower():
                raise ValueError("يوجد جهاز بهذا الاسم")
            if d["ip"] == row["ip"]:
                raise ValueError(f"العنوان مستخدم بالفعل للجهاز {d['name']}")
    with CSV_LOCK:
        rows, fields = _read_csv_rows()
        for r in rows:
            if (r.get("name") or "").strip().lower() == row["name"].lower():
                raise ValueError("يوجد جهاز بهذا الاسم")
            if (r.get("ip") or "").strip() == row["ip"]:
                raise ValueError(f"العنوان مستخدم بالفعل للجهاز {(r.get('name') or '').strip()}")
        rows.append(row)
        _write_csv_rows(rows, fields)
    with LOCK:
        DEVS[row["name"]] = make_dev(row)
    return row


def update_device(old_name, data):
    row = normalize_device(data)
    with CSV_LOCK:
        rows, fields = _read_csv_rows()
        idx = next((i for i, r in enumerate(rows)
                    if (r.get("name") or "").strip() == old_name), None)
        if idx is None:
            raise ValueError("لم أجد الجهاز")
        for i, r in enumerate(rows):
            if i == idx:
                continue
            if (r.get("name") or "").strip().lower() == row["name"].lower():
                raise ValueError("يوجد جهاز آخر بهذا الاسم")
            if (r.get("ip") or "").strip() == row["ip"]:
                raise ValueError(f"العنوان مستخدم بالفعل للجهاز {(r.get('name') or '').strip()}")
        # اللوحة لا تستلم المجتمع المحفوظ، فالحقل الفارغ يعني «لا تغيّر»
        if not row["snmp_community"] and not data.get("clear_snmp_community"):
            row["snmp_community"] = (rows[idx].get("snmp_community") or "").strip()
        if "parent_port" not in data and row["parent"]:
            row["parent_port"] = (rows[idx].get("parent_port") or "").strip()
        merged = dict(rows[idx])
        merged.update(row)
        rows[idx] = merged
        if old_name != row["name"]:
            for r in rows:
                if (r.get("parent") or "").strip() == old_name:
                    r["parent"] = row["name"]
        _write_csv_rows(rows, fields)
    with LOCK:
        old = DEVS.pop(old_name, None)
        if old and old_name == row["name"] and old["ip"] == row["ip"]:
            old.update({k: row[k] for k in ("kind", "parent", "group", "snmp",
                                            "snmp_community", "profile", "parent_port")})
            old["limits"] = dev_settings(row)
            DEVS[row["name"]] = old
        else:
            DEVS[row["name"]] = make_dev(row)
        for d in DEVS.values():
            if d["parent"] == old_name and old_name != row["name"]:
                d["parent"] = row["name"]
    if old_name != row["name"]:
        close_incidents(old_name, time.time())
        try:
            db_exec("UPDATE wifi_clients SET ap=? WHERE ap=?", (row["name"], old_name))
        except Exception as e:
            log(f"تعذر نقل سجل المتصلين من {old_name}: {e}")
        with SNMP_LOCK:
            for store in (SNMP_STATE, SNMP_HISTORY, SNMP_PREV):
                if old_name in store:
                    store[row["name"]] = store.pop(old_name)
            for key, when in list(SNMP_ALERTS.items()):
                if key[1] == old_name:
                    SNMP_ALERTS[(key[0], row["name"], key[2])] = SNMP_ALERTS.pop(key)
    return row


def delete_device(name):
    with CSV_LOCK:
        rows, fields = _read_csv_rows()
        kept = [r for r in rows if (r.get("name") or "").strip() != name]
        if len(kept) == len(rows):
            raise ValueError("لم أجد الجهاز")
        for r in kept:
            if (r.get("parent") or "").strip() == name:
                r["parent"] = ""
        _write_csv_rows(kept, fields)
    with LOCK:
        DEVS.pop(name, None)
        if PING_TRACKER is not None:
            PING_TRACKER.forget(name)
        for d in DEVS.values():
            if d["parent"] == name:
                d["parent"] = ""
    close_incidents(name, time.time())
    try:
        db_exec("DELETE FROM sensor_samples WHERE name=?", (name,))
        db_exec("DELETE FROM wifi_clients WHERE ap=?", (name,))
    except Exception as e:
        log(f"تعذر حذف سجل مستشعرات الجهاز {name}: {e}")



def ping(ip, timeout=PING_TIMEOUT, samples=PING_SAMPLES, interval=PING_INTERVAL):
    """Enhanced ping with jitter and packet loss measurement.
    Returns: (up, rtt_ms, packet_loss, min_rtt, max_rtt, avg_rtt, jitter_ms)
    """
    samples_list = []
    for i in range(samples):
        t0 = time.time()
        try:
            with socket.create_connection((ip, 80), timeout=timeout):
                rtt = (time.time() - t0) * 1000
                samples_list.append({"rtt": rtt, "lost": False})
        except (socket.timeout, ConnectionRefusedError, OSError):
            samples_list.append({"rtt": None, "lost": True})
        elapsed = time.time() - t0
        remaining = max(0, interval - elapsed)
        time.sleep(remaining)
    
    up = sum(1 for s in samples_list if not s["lost"]) > 0
    if not up:
        return False, 0, 100, 0, 0, 0, 0
    
    rtts = [s["rtt"] for s in samples_list if s["rtt"] is not None]
    packet_loss = (sum(1 for s in samples_list if s["lost"]) / len(samples_list)) * 100
    min_rtt = min(rtts) if rtts else 0
    max_rtt = max(rtts) if rtts else 0
    avg_rtt = sum(rtts) / len(rtts) if rtts else 0
    # Jitter = average absolute difference between consecutive RTTs
    if len(rtts) > 1:
        jitter = sum(abs(rtts[i] - rtts[i-1]) for i in range(1, len(rtts))) / (len(rtts) - 1)
    else:
        jitter = 0
    
    return True, round(avg_rtt, 1), round(packet_loss, 1), \
           round(min_rtt, 1), round(max_rtt, 1), round(avg_rtt, 1), round(jitter, 1)


def check_http(ip, port=80, timeout=PING_TIMEOUT):
    """Check HTTP/HTTPS endpoint availability and basic responsiveness."""
    import ssl
    started = time.time()
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((ip, port), timeout=timeout)
        with sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                ssock.settimeout(timeout)
                ssock.send(b"GET / HTTP/1.0\r\nHost: {}\r\n\r\n".format(ip).encode())
                response = ssock.recv(4096)
        return True, round((time.time() - started) * 1000, 1), "OK"
    except Exception as e:
        return False, 0, str(e)[:100]


def check_tcp(ip, port, timeout=PING_TIMEOUT):
    """Check TCP port connectivity."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.close()
        return True, 0, "OPEN"
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        return False, 0, str(e)[:50]


def check_dns(hostname, resolver=None):
    """DNS resolution check."""
    try:
        import socket
        addr = socket.gethostbyname(hostname)
        return True, addr, "RESOLVED"
    except socket.gaierror as e:
        return False, None, str(e)[:50]


def chain_has_down(device):
    seen = set()
    parent = device["parent"]
    while parent and parent in DEVS and parent not in seen:
        seen.add(parent)
        if DEVS[parent]["raw"] == "down":
            return True
        parent = DEVS[parent]["parent"]
    return False


def affected_by(name):
    count = 0
    for d in DEVS.values():
        if d["name"] == name or d["raw"] != "down":
            continue
        seen = set()
        parent = d["parent"]
        while parent and parent in DEVS and parent not in seen:
            if parent == name:
                count += 1
                break
            seen.add(parent)
            parent = DEVS[parent]["parent"]
    return count


# ------------------------------------------------------------- الانقطاعات
INCIDENT_LOCK = threading.RLock()
TCP_PROBE_PORTS = (80, 443, 22, 23, 8291, 53, 554, 8080, 445, 3389)


def open_incident(name, ip, kind, started, cause, details, item=""):
    """يفتح انقطاعاً جديداً، أو يعيد معرّف المفتوح لنفس الجهاز/المنفذ."""
    with INCIDENT_LOCK:
        try:
            rows = db_exec("SELECT uid FROM incidents WHERE name=? AND kind=? AND item=? "
                           "AND ended IS NULL", (name, kind, item))
            if rows:
                return rows[0][0]
            uid = uuid.uuid4().hex
            db_exec("INSERT INTO incidents(uid,name,ip,kind,item,started,ended,cause,details) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (uid, name, ip, kind, item, started, None, cause,
                     json.dumps(details, ensure_ascii=False)))
            return uid
        except Exception as e:
            log(f"تعذر تسجيل انقطاع {name}: {e}")
            return None


def update_incident(uid, cause=None, **extra):
    with INCIDENT_LOCK:
        try:
            rows = db_exec("SELECT cause,details FROM incidents WHERE uid=?", (uid,))
            if not rows:
                return
            details = json.loads(rows[0][1] or "{}")
            details.update(extra)
            db_exec("UPDATE incidents SET cause=?, details=? WHERE uid=?",
                    (cause or rows[0][0], json.dumps(details, ensure_ascii=False), uid))
        except Exception as e:
            log(f"تعذر تحديث الانقطاع: {e}")


def close_incidents(name, ended, kind=None, item=None):
    sql, args = "UPDATE incidents SET ended=? WHERE name=? AND ended IS NULL", [ended, name]
    if kind:
        sql += " AND kind=?"
        args.append(kind)
    if item is not None:
        sql += " AND item=?"
        args.append(item)
    with INCIDENT_LOCK:
        try:
            db_exec(sql, tuple(args))
        except Exception as e:
            log(f"تعذر إغلاق انقطاع {name}: {e}")


def tcp_alive(ip, timeout=0.8):
    """أول منفذ TCP يرد (قبولاً أو رفضاً) يعني أن الجهاز حي رغم فشل ping."""
    def attempt(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port
        except ConnectionRefusedError:
            return port
        except OSError:
            return None
    with ThreadPoolExecutor(max_workers=len(TCP_PROBE_PORTS)) as ex:
        for port in ex.map(attempt, TCP_PROBE_PORTS):
            if port is not None:
                return port
    return None


def diagnose_down(items):
    """يشخّص دفعة أجهزة انقطعت للتو. يعمل في خيط مستقل حتى لا يؤخر الفحص.

    items: قائمة (uid, name, إرسال_إشعار).
    """
    with LOCK:
        devs = {n: dict(d) for n, d in DEVS.items()}
    roots = {n: root_cause(n, devs) for _, n, _ in items if n in devs}
    # قراءة منافذ الأب الآن: قراءة ما قبل الانقطاع لا تظهر سقوط الرابط
    parents = {}
    if SNMP_ON:
        wanted = {devs[n]["parent"] for n, root in roots.items()
                  if not root and devs[n]["parent"] in devs}
        allowed = {d["name"] for d in snmp_candidates()}
        for parent in wanted & allowed:
            if devs[parent]["raw"] != "up":
                continue
            try:
                if poll_device(parent, force=True).get("ok"):
                    parents[parent] = snmp_snapshot(parent)
            except Exception as e:
                log(f"تعذر قراءة منافذ {parent}: {e}")
    for uid, name, announce in items:
        if name not in devs:
            continue
        try:
            dev = devs[name]
            alive = None if roots.get(name) else tcp_alive(dev["ip"])
            found = diagnose(name, devs, parents.get(dev["parent"]), alive,
                             snmp_snapshot(name))
            update_incident(uid, found["cause"], code=found["code"],
                            confidence=found["confidence"], score=found.get("score"),
                            evidence=found["evidence"],
                            advice=found["advice"], affected=found["affected"])
            if announce:
                notify(f"🔎 تشخيص {name} ({dev['ip']})\nالسبب المرجّح: {found['cause']}\n"
                       f"الثقة: {found['confidence']}\n• " + "\n• ".join(found["advice"]),
                       "device_down")
        except Exception as e:
            log(f"تعذر تشخيص {name}: {e}")


def poll_recovered(names):
    """استعلام فوري بعد العودة لاكتشاف إعادة التشغيل."""
    allowed = {d["name"] for d in snmp_candidates()}
    for name in names:
        if name in allowed:
            try:
                poll_device(name, force=True)
            except Exception as e:
                log(f"تعذر استعلام {name} بعد عودته: {e}")


def track_snmp_changes(dev, previous, uptime, interfaces, now):
    """يسجل إعادة التشغيل وسقوط المنافذ وعودتها من مقارنة قراءتين."""
    name, ip = dev["name"], dev["ip"]
    before_up = (previous.get("sys") or {}).get("uptime_seconds")
    if before_up and uptime is not None and uptime < before_up:
        booted = now - uptime
        cause = "أعيد تشغيل الجهاز (انقطاع كهرباء أو إعادة تشغيل يدوية/تلقائية)"
        evidence = [f"مدة التشغيل صارت {fmt_dur(uptime)} بعد أن كانت {fmt_dur(before_up)}"]
        uid = open_incident(name, ip, "reboot", booted, cause, {"evidence": evidence})
        if uid:
            close_incidents(name, now, "reboot")
        try:
            # الانقطاع الذي انتهى بإعادة التشغيل يأخذ هذا الدليل
            for row in db_exec("SELECT uid FROM incidents WHERE name=? AND kind='device' "
                               "AND (ended IS NULL OR ended>=?) ORDER BY started DESC LIMIT 1",
                               (name, booted - 600)):
                update_incident(row[0], after_return=cause)
        except Exception as e:
            log(f"تعذر ربط إعادة التشغيل بالانقطاع: {e}")
        log_event(now, name, ip, "reboot")

    old = {r["name"]: r for r in (previous.get("interfaces") or [])}
    for row in interfaces:
        port = str(row.get("name"))
        before = old.get(row["name"])
        if row.get("oper") == 1:
            close_incidents(name, now, "port", port)
        elif before and before.get("oper") == 1:
            disabled = row.get("admin") == 2
            with LOCK:
                behind = [d["name"] for d in DEVS.values() if d["parent"] == name
                          and d.get("parent_port", "").lower() == port.lower()]
            evidence = [f"السرعة قبل السقوط: {before.get('speed') or '—'} Mbps",
                        f"أخطاء المنفذ: {row.get('in_errors') or 0} دخول / "
                        f"{row.get('out_errors') or 0} خروج"]
            if row.get("alias"):
                evidence.append(f"وصف المنفذ: {row['alias']}")
            open_incident(
                name, ip, "port", now,
                f"المنفذ {port} معطّل إدارياً" if disabled else
                f"انقطع الرابط على المنفذ {port}",
                {"evidence": evidence, "affected": behind,
                 "advice": ["فعّل المنفذ من إعدادات الجهاز"] if disabled else
                           ["تحقق من الكابل ومن الجهاز المتصل بالمنفذ"]},
                item=port)


# ---------------------------------------------------------------- تيليجرام
def email_ready():
    em = EMAIL or {}
    return bool(em.get("enabled") and em.get("host") and em.get("to"))


def webhook_ready():
    wh = WEBHOOK or {}
    url = str(wh.get("url") or "").strip()
    return bool(wh.get("enabled") and url.startswith(("http://", "https://")))


def webhook_on(kind):
    if not webhook_ready():
        return False
    kinds = (WEBHOOK or {}).get("kinds") or []
    return not kinds or not kind or kind in kinds


def chat_kinds_on(kind):
    """هل يُرسل هذا النوع إلى Slack/Teams؟ يتبع نفس قائمة الأنواع."""
    kinds = (WEBHOOK or {}).get("kinds") or []
    return not kinds or not kind or kind in kinds


def _fill_template(tpl, values):
    """يستبدل {key} بالقيم المعروفة فقط، ويترك غير المعروف كما هو."""
    def sub(m):
        return str(values.get(m.group(1), m.group(0)))
    return re.sub(r"\{(\w+)\}", sub, tpl)


def _escalated_notify(text, kind):
    """يطبّق سياسة التصعيد بعد تكرار تنبيهات غير مستلمة.

    يعيد (نص, نوع) الواجب إرسالهما، ولا يرفع استثناءاً أبداً: عند أي خطأ
    يعيد التنبيه الأصلي كما هو حتى لا تتعطل دورة المراقبة.
    """
    try:
        policy = ESCALATION_POLICIES.get(kind) or ESCALATION_POLICIES["default"]
        interval = max(1, int(policy["interval_minutes"])) * 60
        now = time.time()
        with ESC_LOCK:
            st = ESCALATION_STATE.get(kind)
            if not st or now - st["first"] > interval * (policy["retries"] + 2):
                ESCALATION_STATE[kind] = {"first": now, "last": now,
                                          "count": 1, "fallback": False}
                return text, kind
            st["count"] += 1
            if now - st["last"] < interval:
                return text, kind
            st["last"] = now
            if not st["fallback"] and st["count"] > policy["retries"]:
                st["fallback"] = True
                fb = policy["fallback_kind"]
                short = (NOTIF_TEMPLATES.get(kind) or NOTIF_TEMPLATES["default"])[0]
                head = _fill_template(short, {
                    "first": text.splitlines()[0] if text else "",
                    "kind": kind, "time": now_str()})
                return ("⬆️ تصعيد: التنبيه التالي لم يُستلم\n" + head + "\n\n" + text,
                        fb)
        return text, kind
    except Exception:
        return text, kind


def notify(text, kind=None, escalate=True):
    """يرسل التنبيه عبر القنوات مع تطبيق سياسة التصعيد عند الحاجة."""
    text = str(text)
    log("إشعار: " + text.replace("\n", " | "))
    if kind and not notif_on(kind):
        return
    final_text, send_kind = text, kind
    if escalate and kind:
        final_text, send_kind = _escalated_notify(text, kind)
    if email_ready():
        try:
            while EMAILQ.qsize() >= EMAIL_MAX_QUEUE:
                EMAILQ.get_nowait()
        except Exception:
            pass
        EMAILQ.put(final_text)
    if webhook_on(send_kind):
        try:
            while HOOKQ.qsize() >= HOOK_MAX_QUEUE:
                HOOKQ.get_nowait()
        except Exception:
            pass
        HOOKQ.put((final_text, send_kind or "info", "webhook"))
    if chat_kinds_on(send_kind):
        for channel in ("slack", "teams"):
            if not (WEBHOOK or {}).get(channel + "_url"):
                continue
            try:
                while HOOKQ.qsize() >= HOOK_MAX_QUEUE:
                    HOOKQ.get_nowait()
            except Exception:
                pass
            HOOKQ.put((final_text, send_kind or "info", channel))
    if not TG_ON:
        return
    try:
        while OUTQ.qsize() >= TG_MAX_QUEUE:
            OUTQ.get_nowait()
    except Exception:
        pass
    OUTQ.put(final_text)


_tg_session = requests.Session()


def tg_send(chat, text):
    """ترجع "ok" عند النجاح، "drop" عند خطأ دائم، و"retry" عند خطأ مؤقت."""
    try:
        r = _tg_session.post(
            f"https://api.telegram.org/bot{TOKEN}/sendMessage",
            data={
                "chat_id": chat,
                "text": text[:3900],
                "disable_web_page_preview": "true",
            },
            timeout=15,
        )
    except Exception:
        return "retry"  # غالباً الإنترنت مقطوع: تبقى الرسالة بالانتظار وتُرسل عند العودة
    if r.ok:
        return "ok"
    if r.status_code in (400, 403):
        log(f"تيليجرام رفض المحادثة {chat}: {r.status_code} {r.text[:120]}")
        return "drop"  # خطأ دائم: لا فائدة من إعادة المحاولة
    log(f"تيليجرام: {r.status_code} {r.text[:120]}")
    return "retry"


def tg_worker():
    pending = deque()  # عناصرها [نص, مجموعة المحادثات المتبقية]
    backoff = 5
    while True:
        try:
            while True:
                pending.append([OUTQ.get_nowait(), set(CHATS)])
        except queue.Empty:
            pass
        while len(pending) > TG_MAX_PENDING:
            pending.popleft()
        if not pending:
            time.sleep(1)
            continue
        item = pending[0]
        for chat in list(item[1]):
            if tg_send(chat, item[0]) != "retry":
                item[1].discard(chat)
        if not item[1]:
            pending.popleft()
            backoff = 5
        else:
            time.sleep(backoff)
            backoff = min(300, backoff * 2)


# ---------------------------------------------------------------- البريد
def email_send(subject, text):
    """يرسل رسالة بريد واحدة. يعيد None عند النجاح أو نص الخطأ."""
    em = dict(EMAIL or {})
    host = str(em.get("host") or "").strip()
    to = list(em.get("to") or [])
    if not host or not to:
        return "لم يُضبط خادم البريد أو المستلمون"
    sender = str(em.get("from") or em.get("user") or "").strip()
    if not sender:
        return "لم يُحدد مرسل البريد (from)"
    password = os.environ.get("NABD_SMTP_PASSWORD", "") or str(em.get("password") or "")
    msg = EmailMessage()
    msg["Subject"] = str(subject)[:180]
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg.set_content(str(text))
    port = to_int(em.get("port"), 587) or 587
    context = ssl.create_default_context()
    try:
        if em.get("ssl"):
            server = smtplib.SMTP_SSL(host, port, timeout=25, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=25)
        with server:
            server.ehlo()
            if em.get("tls") and not em.get("ssl"):
                server.starttls(context=context)
                server.ehlo()
            if em.get("user"):
                server.login(em["user"], password)
            server.send_message(msg)
        return None
    except Exception as e:
        return str(e)


def email_worker():
    pending = deque()  # [نص, محاولات]
    while True:
        try:
            while True:
                pending.append([EMAILQ.get_nowait(), 0])
        except queue.Empty:
            pass
        while len(pending) > EMAIL_MAX_QUEUE:
            pending.popleft()
        if not pending:
            time.sleep(1)
            continue
        text, tries = pending[0]
        first = next((ln for ln in str(text).splitlines() if ln.strip()), "تنبيه نبض")
        err = email_send("نبض — " + first[:120], text)
        if err is None:
            pending.popleft()
            continue
        tries += 1
        pending[0][1] = tries
        if tries >= 3:
            log(f"تعذر إرسال البريد بعد 3 محاولات: {err}")
            pending.popleft()
        else:
            time.sleep(min(120, 15 * tries))


# ---------------------------------------------------------------- Webhook
_hook_session = requests.Session()


def webhook_send(text, kind="info", url=None, secret=None):
    """يرسل حدثاً JSON إلى Webhook. يعيد ok/drop/retry أو نص الخطأ للاختبار."""
    wh = WEBHOOK or {}
    url = str(url if url is not None else wh.get("url") or "").strip()
    if not url.startswith(("http://", "https://")) or len(url) > 2000:
        return "رابط Webhook غير صالح (يجب أن يبدأ بـ http:// أو https://)"
    secret = str(secret if secret is not None else wh.get("secret") or "")
    payload = {
        "source": "nabd",
        "version": VERSION,
        "kind": str(kind or "info")[:64],
        "title": str(text).splitlines()[0][:180] if str(text).splitlines() else "نبض",
        "text": str(text)[:8000],
        "timestamp": time.time(),
        "time": now_str(),
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "Nabd/" + str(VERSION),
        "X-Nabd-Source": "nabd",
        "X-Nabd-Event": payload["kind"],
    }
    if secret:
        headers["X-Nabd-Signature"] = "sha256=" + hmac.new(
            secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    try:
        r = _hook_session.post(url, data=body, headers=headers, timeout=12)
    except Exception as e:
        return "retry"  # انقطاع شبكة مؤقت: تبقى الرسالة في الانتظار
    if 200 <= r.status_code < 300:
        return "ok"
    if r.status_code in (408, 429) or r.status_code >= 500:
        return f"retry ({r.status_code})"
    return f"drop ({r.status_code})"


def chat_send(text, channel="slack", url=None):
    """يرسل نصاً إلى Slack أو Teams Incoming Webhook. يعيد ok/drop/retry."""
    wh = WEBHOOK or {}
    if channel == "slack":
        url = str(url if url is not None else wh.get("slack_url") or "").strip()
        payload = {"text": str(text)[:3900]}
    else:
        url = str(url if url is not None else wh.get("teams_url") or "").strip()
        first = (str(text).splitlines() or ["نبض"])[0][:120]
        payload = {"@type": "MessageCard",
                   "@context": "https://schema.org/extensions",
                   "summary": first, "themeColor": "D62222",
                   "text": str(text)[:3900].replace("\n", "\n\n")}
    if not url.startswith(("http://", "https://")) or len(url) > 2000:
        return "drop (رابط غير مضبوط)"
    try:
        r = _hook_session.post(url, json=payload, timeout=12)
    except Exception:
        return "retry"
    if 200 <= r.status_code < 300:
        return "ok"
    if r.status_code in (408, 429) or r.status_code >= 500:
        return f"retry ({r.status_code})"
    return f"drop ({r.status_code})"


def webhook_worker():
    pending = deque()  # [نص, نوع, قناة, محاولات]
    while True:
        try:
            while True:
                item = HOOKQ.get_nowait()
                text, kind, channel = (item if len(item) == 3 else (item[0], item[1], "webhook"))
                pending.append([text, kind, channel, 0])
        except queue.Empty:
            pass
        while len(pending) > HOOK_MAX_QUEUE:
            pending.popleft()
        if not pending:
            time.sleep(1)
            continue
        text, kind, channel, tries = pending[0]
        result = (webhook_send(text, kind) if channel == "webhook"
                  else chat_send(text, channel))
        if result == "ok" or result.startswith("drop"):
            pending.popleft()
            if result.startswith("drop"):
                log(f"{channel} رفض الإرسال: {result}")
            continue
        tries += 1
        pending[0][3] = tries
        if tries >= 3:
            log(f"تعذر إرسال {channel} بعد 3 محاولات: {result}")
            pending.popleft()
        else:
            time.sleep(min(60, 10 * tries))


# ---------------------------------------------------------------- دورة الفحص
def send_group(items, icon, title, tail_fn, kind=None):
    if not items:
        return
    stamp = now_str()
    if len(items) <= 5:
        for d in items:
            notify(
                f"{icon} {title}: {d['name']} ({d['ip']})\n"
                f"النوع: {d['kind']} | المجموعة: {d['group']}\n"
                f"{tail_fn(d)}الوقت: {stamp}",
                kind,
            )
        return
    groups = {}
    for d in items:
        groups[d["group"]] = groups.get(d["group"], 0) + 1
    lines = "\n".join(f"• {g}: {n}" for g, n in sorted(groups.items(), key=lambda x: -x[1]))
    names = "، ".join(d["name"] for d in items[:12]) + (" ..." if len(items) > 12 else "")
    notify(f"{icon} {title} ({len(items)} جهاز دفعة واحدة)\n{lines}\n{names}\nالوقت: {stamp}", kind)


def cycle():
    with LOCK:
        names = list(DEVS)

    # Collector مستقل: فحص متوازٍ بمهلة صارمة، ثم نشر النتائج قبل أي قرار تنبيه.
    targets = as_targets([(name, DEVS[name]["ip"]) for name in names])
    scheduler = ProbeScheduler(PingProbe(timeout=PROBE_TIMEOUT),
                               max_workers=WORKERS, timeout=PROBE_TIMEOUT)
    raw_results = scheduler.run(targets)
    COLLECTOR_PUBLISHER.publish_many(raw_results)
    COLLECTOR_PUBLISHER.drain()
    results = [(name, result.ok, result.latency_ms) for name, result in raw_results]
    transitions = {}
    for name, result in raw_results:
        if PING_TRACKER is not None:
            transitions[name] = PING_TRACKER.record(name, result.ok)

    now = time.time()
    downs, ups = [], []
    deps, down_dur = {}, {}
    net_msg = None
    maint = maintenance_map()

    with LOCK:
        for name, ok, rtt in results:
            d = DEVS[name]
            transition = transitions.get(name)
            if ok:
                d["fails"] = 0
                d["rtt"] = rtt
                d["raw"] = "up"
                d["last_ok"] = now
            else:
                d["fails"] = (transition.consecutive_failures if transition
                              else d["fails"] + 1)
                should_down = (transition.state == "down" if transition
                               else d["fails"] >= THRESH)
                if should_down and d["raw"] != "down":
                    d["raw"] = "down"
                    d["down_at"] = now
                    d["rtt"] = None

        for d in DEVS.values():
            old = d["eff"]
            if d["raw"] == "up":
                new = "up"
            elif d["raw"] == "down":
                new = "unreachable" if chain_has_down(d) else "down"
            else:
                new = "unknown"
            if new == d["eff"]:
                continue
            silent_maint = d["name"] in maint
            d["eff"] = new
            d["since"] = now
            if new == "down":
                if d["kind"] != "internet":
                    d["alerted"] = True
                    if not silent_maint:
                        downs.append(d)
                log_event(now, d["name"], d["ip"], "down")
            elif new == "unreachable":
                log_event(now, d["name"], d["ip"], "unreachable")
            elif new == "up":
                if d["alerted"]:
                    d["alerted"] = False
                    if not silent_maint:
                        ups.append(d)
                if old != "unknown":
                    log_event(now, d["name"], d["ip"], "up")

        # الانقطاعات: تُفتح عند السقوط وتُغلق عند العودة (حتى بعد إعادة تشغيل نبض)
        to_diagnose, recovered = [], []
        for d in DEVS.values():
            if d["eff"] in ("down", "unreachable") and d["since"] == now:
                uid = open_incident(d["name"], d["ip"], "device", d.get("down_at") or now,
                                    "قيد التشخيص", {"state": d["eff"]})
                if uid:
                    update_incident(uid, state=d["eff"])
                    announce = d["eff"] == "down" and d["name"] not in maint
                    to_diagnose.append((uid, d["name"], announce))
            elif d["eff"] == "up" and d["since"] == now:
                close_incidents(d["name"], now, "device")
                recovered.append(d["name"])

        deps = {d["name"]: affected_by(d["name"]) for d in downs}
        down_dur = {d["name"]: now - (d["down_at"] or d["since"]) for d in ups}

        # حالة الإنترنت: نعتمد على الفحص المباشر لخوادم الإنترنت.
        # هذا يتعامل أيضاً مع انقطاع الإنترنت الذي يكون سببه الراوتر نفسه.
        nets = [d for d in DEVS.values() if d["kind"] == "internet"]
        NET["probes"] = len(nets)
        NET["probes_up"] = sum(1 for d in nets if d["raw"] == "up")
        if nets:
            if NET["probes_up"] > 0:
                ns = "up"
            elif all(d["raw"] == "down" for d in nets):
                ns = "down"
            else:
                ns = NET["state"]
            if ns != NET["state"]:
                isp = next((d for d in DEVS.values() if d["kind"] == "isp"), None)
                isp_txt = ""
                if isp:
                    isp_txt = "\nبوابة المزود: " + ("متاحة" if isp["raw"] == "up" else "لا تستجيب") + "\n"
                if ns == "down":
                    NET["down_at"] = now
                    net_msg = f"🌐❌ انقطع الإنترنت{isp_txt}\nالوقت: {now_str()}"
                    log_event(now, "الإنترنت", "-", "down")
                elif NET["state"] == "down":
                    dur = fmt_dur(now - (NET["down_at"] or now))
                    net_msg = f"🌐✅ عاد الإنترنت\nمدة الانقطاع: {dur}\nالوقت: {now_str()}"
                    log_event(now, "الإنترنت", "-", "up")
                NET["state"] = ns
                NET["since"] = now
        NET["ready"] = True

    def down_tail(d):
        n = deps.get(d["name"], 0)
        return f"⛓ بسببه تعذّر الوصول إلى {n} جهاز\n" if n else ""

    send_group(downs, "🔴", "سقط", down_tail, "device_down")
    send_group(ups, "🟢", "رجع", lambda d: f"مدة الانقطاع: {fmt_dur(down_dur.get(d['name'], 0))}\n", "device_up")
    if net_msg:
        notify(net_msg, "internet")
    if to_diagnose:
        threading.Thread(target=diagnose_down, args=(to_diagnose,), daemon=True).start()
    if recovered and SNMP_ON:
        threading.Thread(target=poll_recovered, args=(recovered,), daemon=True).start()


def monitor_loop():
    last_hb = None
    last_prune = None
    last_ext_sync = 0.0
    while True:
        started = time.time()
        try:
            apply_maintenance_schedules()
        except Exception as e:
            log(f"خطأ في الصيانة المجدولة: {e}")
        try:
            cycle()
            bump_status()
        except Exception as e:
            log(f"خطأ في دورة الفحص: {e}")
        LAST_CYCLE["at"] = time.time()
        LAST_CYCLE["duration"] = round(LAST_CYCLE["at"] - started, 2)
        try:
            record_samples()
        except Exception as e:
            log(f"خطأ في حفظ القياسات: {e}")
        try:
            today = date.today()
            if last_prune != today:
                prune_events()
                prune_samples()
                last_prune = today
            try:
                DBM.maybe_backup()
            except Exception as e:
                log(f"تعذر إنشاء نسخة احتياطية تلقائية: {e}")
            if DBM.external_dir and time.time() - last_ext_sync >= 3600:
                last_ext_sync = time.time()
                try:
                    ext = DBM.sync_external()
                    if ext.get("error"):
                        log(f"مزامنة النسخ الخارجية: {ext['error']}")
                    elif ext.get("copied"):
                        log(f"نُسخت {len(ext['copied'])} نسخة إلى المجلد الخارجي {ext.get('path')}")
                except Exception as e:
                    log(f"تعذر مزامنة النسخ الخارجية: {e}")
            now = datetime.now()
            if HB_HOUR is not None and now.hour == HB_HOUR and last_hb != today:
                last_hb = today
                with LOCK:
                    vals = list(DEVS.values())
                up = sum(1 for d in vals if d["eff"] == "up")
                bad = [d["name"] for d in vals if d["eff"] == "down"]
                unreachable = sum(1 for d in vals if d["eff"] == "unreachable")
                txt = f"💓 نبض يعمل بشكل طبيعي\nمتصل: {up} من {len(vals)}"
                if bad:
                    txt += f"\nمتوقف: {len(bad)} ← " + "، ".join(bad[:15])
                if unreachable:
                    txt += f"\nتعذر الوصول (بسبب جهاز أعلى): {unreachable}"
                try:
                    txt += "\n\n" + smart_summary_text("24h")
                except Exception as e:
                    log(f"تعذر بناء الملخص الذكي: {e}")
                notify(txt, "daily_report")
        except Exception as e:
            log(f"خطأ في التقرير اليومي: {e}")
        time.sleep(max(1, INTERVAL - (time.time() - started)))


# ---------------------------------------------------------------- SNMP والمراقبة الاحترافية
SYS_OIDS = {
    "descr": "1.3.6.1.2.1.1.1.0",
    "objectid": "1.3.6.1.2.1.1.2.0",
    "uptime": "1.3.6.1.2.1.1.3.0",
    "name": "1.3.6.1.2.1.1.5.0",
    "contact": "1.3.6.1.2.1.1.4.0",
    "location": "1.3.6.1.2.1.1.6.0",
}
IF_BASE = "1.3.6.1.2.1.2.2.1"
IF_COLUMNS = {2: "descr", 3: "type", 5: "speed_bps", 6: "mac", 7: "admin",
              8: "oper", 10: "in_octets", 13: "in_discards", 14: "in_errors",
              16: "out_octets", 19: "out_discards", 20: "out_errors"}
IFX_BASE = "1.3.6.1.2.1.31.1.1.1"
IFX_COLUMNS = {1: "name", 6: "in_hc", 10: "out_hc", 15: "high_speed", 18: "alias"}
CPU_WALK = "1.3.6.1.2.1.25.3.3.1.2"
CPU_UCD_IDLE = "1.3.6.1.4.1.2021.11.11.0"
MEM_BASE = "1.3.6.1.2.1.25.2.3.1"
MEM_COLUMNS = {3: "descr", 4: "unit", 5: "size", 6: "used"}
UCD_MEM_TOTAL = "1.3.6.1.4.1.2021.4.5.0"
UCD_MEM_AVAIL = "1.3.6.1.4.1.2021.4.6.0"
MT_OPT_BASE = "1.3.6.1.4.1.14988.1.1.19.1.1"
MT_OPT_COLUMNS = {1: "index", 2: "name", 3: "rx_loss", 4: "tx_fault",
                  5: "wavelength", 6: "temp", 7: "voltage", 8: "bias",
                  9: "tx_power", 10: "rx_power", 11: "vendor", 12: "serial"}
MT_WL_RTAB = "1.3.6.1.4.1.14988.1.1.1.2.1"
MT_WL_RTAB_COLUMNS = {1: "mac", 2: "iface", 3: "signal", 4: "tx_bytes",
                      5: "rx_bytes", 6: "tx_packets", 7: "rx_packets",
                      8: "tx_rate", 9: "rx_rate", 11: "uptime", 12: "snr"}
MT_WL_AP = "1.3.6.1.4.1.14988.1.1.1.3.1"
MT_WL_AP_COLUMNS = {4: "ssid", 5: "bssid", 6: "stations"}
MT_WL_STAT = "1.3.6.1.4.1.14988.1.1.1.1.1"
MT_WL_STAT_COLUMNS = {2: "tx_rate", 3: "rx_rate", 4: "signal", 5: "ssid",
                      6: "bssid", 7: "freq", 8: "band", 9: "tx_ccq", 10: "rx_ccq"}
UB_WL_STAT = "1.3.6.1.4.1.41112.1.4.5.1"
UB_WL_STAT_COLUMNS = {2: "ssid", 4: "ap_mac", 5: "signal", 6: "rssi",
                      7: "ccq", 8: "noise", 9: "tx_rate", 10: "rx_rate",
                      15: "stations"}
UB_WL_STA = "1.3.6.1.4.1.41112.1.4.7.1"
UB_WL_STA_COLUMNS = {1: "mac", 2: "name", 3: "signal", 4: "noise", 5: "distance",
                     6: "ccq", 10: "ip", 11: "tx_rate", 12: "rx_rate",
                     13: "tx_bytes", 14: "rx_bytes", 15: "uptime"}
MT_HEALTH_TEMP = "1.3.6.1.4.1.14988.1.1.3.10.0"
MT_HEALTH_CPU_TEMP = "1.3.6.1.4.1.14988.1.1.3.11.0"


def _num(value, default=None):
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        return value
    try:
        text = str(value).strip()
        return float(text) if "." in text else int(text)
    except (TypeError, ValueError):
        return default


def _safe_walk(client, base, max_rows=4000):
    try:
        return client.walk(base, max_rows=max_rows)
    except (SNMPError, OSError):
        return {}


def _walk_table(client, base, columns, max_rows=4000):
    """جدول متسامح: يتوقف عند أول عمود لا يستجيب بدل تعليق الاستعلام."""
    out = {}
    for col, name in columns.items():
        try:
            walked = client.walk(f"{base}.{col}", max_rows=max_rows)
        except (SNMPError, OSError):
            break
        prefix = f"{base}.{col}."
        for oid, value in walked.items():
            if not oid.startswith(prefix):
                continue
            idx = oid[len(prefix):]
            out.setdefault(idx, {})[name] = value
    return out


def _detect_vendor(descr, objectid, profile=""):
    profile = str(profile or "auto").lower()
    if profile in ("mikrotik", "routeros"):
        return "mikrotik"
    if profile in ("ubiquiti", "ubnt"):
        return "ubiquiti"
    if profile == "generic":
        return "generic"
    text = str(descr or "").lower()
    oid = str(objectid or "")
    if oid.startswith("1.3.6.1.4.1.14988") or "routeros" in text or "mikrotik" in text:
        return "mikrotik"
    if oid.startswith("1.3.6.1.4.1.41112") or "ubiquiti" in text or "airmax" in text or "air os" in text:
        return "ubiquiti"
    return "generic"


def _alert_ready(kind, name, key=""):
    cooldown = _as_int(SNMP.get("alert_cooldown_minutes", 30), 30, 0) * 60
    now = time.time()
    skey = (kind, name, key)
    with SNMP_LOCK:
        last = SNMP_ALERTS.get(skey, 0)
        if cooldown and now - last < cooldown:
            return False
        SNMP_ALERTS[skey] = now
        if len(SNMP_ALERTS) > 4000:
            cut = now - 86400
            for k, when in list(SNMP_ALERTS.items()):
                if when < cut:
                    SNMP_ALERTS.pop(k, None)
    return True


def _snmp_credentials(dev):
    community = (dev.get("snmp_community") or "").strip() or str(SNMP.get("community") or "public")
    return community, _as_int(SNMP.get("port", 161), 161, 1), _as_range(
        SNMP.get("timeout", 1.5), 1.5, 0.2, 15), _as_int(SNMP.get("retries", 1), 1, 0)


def _if_name(row, index):
    return str(row.get("name") or row.get("descr") or f"if{index}").strip()


def _read_cpu(client, vendor):
    total, count = 0, 0
    walked = _safe_walk(client, CPU_WALK, max_rows=64)
    for value in walked.values():
        n = _num(value)
        if n is not None and 0 <= n <= 100:
            total += n
            count += 1
    if count:
        return round(total / count, 1)
    idle = _num(client.get_one(CPU_UCD_IDLE))
    if idle is not None and 0 <= idle <= 100:
        return round(100 - idle, 1)
    return None


def _read_memory(client):
    rows = _walk_table(client, MEM_BASE, MEM_COLUMNS, max_rows=128)
    best = None
    for row in rows.values():
        descr = str(row.get("descr") or "").lower()
        unit = _num(row.get("unit"))
        size = _num(row.get("size"))
        used = _num(row.get("used"))
        if unit is None or size is None:
            continue
        if size <= 0:
            continue
        score = size * unit
        if any(k in descr for k in ("physical", "main memory", "system memory", "ram")):
            score *= 4
        if best is None or score > best[0]:
            best = (score, unit, size, used or 0, descr)
    if best:
        _score, unit, size, used, descr = best
        total = int(size * unit)
        used_b = int(min(size, used) * unit)
        pct = round(used_b * 100 / total, 1) if total else None
        return {"total": total, "used": used_b,
                "free": max(0, total - used_b), "pct": pct, "label": descr}
    total_kb = _num(client.get_one(UCD_MEM_TOTAL))
    avail_kb = _num(client.get_one(UCD_MEM_AVAIL))
    if total_kb and avail_kb is not None:
        total = int(total_kb * 1024)
        free = int(max(0, min(total_kb, avail_kb)) * 1024)
        return {"total": total, "used": total - free, "free": free,
                "pct": round((total - free) * 100 / total, 1) if total else None,
                "label": "RAM"}
    return None


def _read_interfaces(client, rates_prev, now):
    base_rows = _walk_table(client, IF_BASE, IF_COLUMNS)
    xrows = _walk_table(client, IFX_BASE, IFX_COLUMNS)
    interfaces = []
    total_in = total_out = 0.0
    prev_oper = {}
    for idx, row in base_rows.items():
        xrow = xrows.get(idx, {})
        name = _if_name({**row, **xrow}, idx)
        admin = _num(row.get("admin"))
        oper = _num(row.get("oper"))
        high = _num(xrow.get("high_speed"))
        if high is not None and high > 0:
            speed = round(high, 1)
        else:
            speed = round((_num(row.get("speed_bps"), 0) or 0) / 1_000_000, 1)
        in_oct = _num(xrow.get("in_hc"))
        if in_oct is None:
            in_oct = _num(row.get("in_octets"), 0)
        out_oct = _num(xrow.get("out_hc"))
        if out_oct is None:
            out_oct = _num(row.get("out_octets"), 0)
        in_oct, out_oct = int(in_oct or 0), int(out_oct or 0)
        in_bps = out_bps = 0
        was = rates_prev.get(idx)
        if was:
            p_ts, p_in, p_out, p_oper = was
            dt = now - p_ts
            if dt > 0.5:
                if in_oct >= p_in:
                    in_bps = round((in_oct - p_in) * 8 / dt)
                if out_oct >= p_out:
                    out_bps = round((out_oct - p_out) * 8 / dt)
            prev_oper[name] = p_oper
        total_in += in_bps
        total_out += out_bps
        interfaces.append({
            "index": idx, "name": name,
            "descr": str(row.get("descr") or ""),
            "alias": str(xrow.get("alias") or ""),
            "type": _num(row.get("type"), 0),
            "mac": str(row.get("mac") or ""),
            "admin": int(admin) if admin is not None else None,
            "oper": int(oper) if oper is not None else None,
            "speed": speed,
            "in_octets": in_oct, "out_octets": out_oct,
            "in_bps": in_bps, "out_bps": out_bps,
            "in_errors": int(_num(row.get("in_errors"), 0) or 0),
            "out_errors": int(_num(row.get("out_errors"), 0) or 0),
            "in_discards": int(_num(row.get("in_discards"), 0) or 0),
            "out_discards": int(_num(row.get("out_discards"), 0) or 0),
        })
    interfaces.sort(key=lambda r: (
        0 if (r["oper"] == 1) else 1,
        0 if "/" not in r["name"] else 1,
        r["name"],
    ))
    new_prev = {r["index"]: (now, r["in_octets"], r["out_octets"], r["oper"])
                for r in interfaces}
    return interfaces, new_prev, round(total_in), round(total_out)


def _read_optical(client, vendor):
    if vendor not in ("mikrotik", "auto"):
        return []
    rows = _walk_table(client, MT_OPT_BASE, MT_OPT_COLUMNS, max_rows=64)
    sfp = []
    for idx, row in rows.items():
        name = str(row.get("name") or "").strip() or f"SFP {idx}"
        def scaled(key, div):
            value = _num(row.get(key))
            return round(value / div, 2) if value is not None else None
        rx = scaled("rx_power", 1000)
        tx = scaled("tx_power", 1000)
        wavelength = _num(row.get("wavelength"))
        sfp.append({
            "index": idx, "name": name,
            "rx": rx, "tx": tx,
            "temp": _num(row.get("temp")),
            "voltage": scaled("voltage", 1000),
            "bias": scaled("bias", 1000),
            "wavelength": round(wavelength / 100) if wavelength else None,
            "rx_loss": bool(_num(row.get("rx_loss"), 0)),
            "tx_fault": bool(_num(row.get("tx_fault"), 0)),
            "vendor": str(row.get("vendor") or ""),
            "serial": str(row.get("serial") or ""),
        })
    sfp.sort(key=lambda r: r["name"])
    return sfp


ARP_PHYS = "1.3.6.1.2.1.4.22.1.2"   # ipNetToMediaPhysAddress: ‏MAC لكل IP


def norm_mac(value):
    """يوحّد صيغة MAC. البايتات القابلة للطباعة قد تصل نصاً فنعيدها سداسية."""
    text = str(value or "")
    if len(text) == 6:
        return ":".join(f"{ord(ch) & 0xff:02x}" for ch in text)
    digits = re.sub(r"[^0-9a-fA-F]", "", text).lower()
    if len(digits) != 12:
        return text.lower()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def _read_arp(client):
    """خريطة MAC -> IP من جدول ARP في الراوتر أو نقطة الوصول."""
    out = {}
    for oid, value in _safe_walk(client, ARP_PHYS).items():
        parts = oid.split(".")
        mac = norm_mac(value)
        if len(parts) >= 4 and len(mac) == 17:
            out[mac] = ".".join(parts[-4:])
    return out


def _mbps(value):
    value = _num(value)
    # أغلب الأجهزة تعيد السرعة بالبت/ثانية
    return round(value / 1e6, 1) if value is not None and value > 100000 else value


def _seconds(ticks):
    ticks = _num(ticks)
    return None if ticks is None else int(ticks // 100)


def _read_wifi_bridge(client):
    """احتياطي عام لأي AP: يستنتج المتصلين من جدول التمرير القياسي dot1dTpFdb.

    يعمل على Ruijie وغيرها من الأجهزة التي لا نملك MIB الخاصة بها: عنوان MAC
    لكل مدخل هو لاحقة OID، والقيمة منفذ الجسر الذي يُربط بـ ifIndex ثم اسم المنفذ.
    """
    try:
        fdb = client.walk("1.3.6.1.2.1.17.4.3.1.2", max_rows=2000)
    except Exception:
        return []
    if not fdb:
        return []
    try:
        port_if = client.walk("1.3.6.1.2.1.17.1.4.1.2", max_rows=256)
    except Exception:
        port_if = {}
    if_names = {}
    try:
        for oid, val in client.walk("1.3.6.1.2.1.2.2.1.2", max_rows=512).items():
            if_names[oid.rsplit(".", 1)[-1]] = str(val)
    except Exception:
        pass
    out = []
    for oid, port in fdb.items():
        parts = oid.split(".")[-6:]
        try:
            mac_bytes = [int(p) for p in parts]
        except ValueError:
            continue
        if len(mac_bytes) != 6 or any(not 0 <= b <= 255 for b in mac_bytes):
            continue
        if mac_bytes[0] & 1:      # multicast/broadcast ليس جهازاً
            continue
        mac = ":".join(f"{b:02x}" for b in mac_bytes)
        if_idx = port_if.get(f"1.3.6.1.2.1.17.1.4.1.2.{port}")
        iface = if_names.get(str(if_idx), "") if if_idx is not None else ""
        out.append({"kind": "client", "mac": mac, "name": "", "ssid": iface,
                    "signal": None, "noise": None, "snr": None, "tx_rate": None,
                    "rx_rate": None, "ccq": None, "freq": None, "band": "",
                    "ip": "", "uptime": None, "tx_bytes": None, "rx_bytes": None})
    return out


def _read_wifi(client, vendor):
    wifi = []
    errors = 0
    def add(row, kind, extra=None):
        item = {"kind": kind, "mac": str(row.get("mac") or ""),
                "name": str(row.get("name") or ""),
                "ssid": str(row.get("ssid") or ""),
                "signal": _num(row.get("signal")),
                "noise": _num(row.get("noise")),
                "snr": _num(row.get("snr")),
                "tx_rate": _num(row.get("tx_rate")),
                "rx_rate": _num(row.get("rx_rate")),
                "ccq": _num(row.get("ccq")),
                "freq": _num(row.get("freq")),
                "band": str(row.get("band") or ""),
                "ip": str(row.get("ip") or ""),
                "uptime": _num(row.get("uptime")),
                "tx_bytes": _num(row.get("tx_bytes")),
                "rx_bytes": _num(row.get("rx_bytes"))}
        if extra:
            item.update(extra)
        wifi.append(item)
    if vendor in ("mikrotik", "auto"):
        rows = _walk_table(client, MT_WL_RTAB, MT_WL_RTAB_COLUMNS, max_rows=2000)
        for idx, row in rows.items():
            parts = idx.split(".")
            if not row.get("mac") and len(parts) >= 7:
                row["mac"] = ":".join(f"{int(p):02x}" for p in parts[-7:-1])
            add(row, "client", {"mac": norm_mac(row.get("mac")),
                                "tx_rate": _mbps(row.get("tx_rate")),
                                "rx_rate": _mbps(row.get("rx_rate")),
                                "uptime": _seconds(row.get("uptime"))})
        aps = _walk_table(client, MT_WL_AP, MT_WL_AP_COLUMNS, max_rows=256)
        for idx, row in aps.items():
            add(row, "ap", {"name": f"AP {idx}", "ccq": None})
        radios = _walk_table(client, MT_WL_STAT, MT_WL_STAT_COLUMNS, max_rows=256)
        for idx, row in radios.items():
            add(row, "radio", {"name": str(row.get("ssid") or f"radio{idx}"),
                               "ccq": _num(row.get("tx_ccq"))})
    if vendor in ("ubiquiti", "auto"):
        rows = _walk_table(client, UB_WL_STA, UB_WL_STA_COLUMNS, max_rows=2000)
        for _idx, row in rows.items():
            add(row, "client", {"mac": norm_mac(row.get("mac")),
                                "tx_rate": _mbps(row.get("tx_rate")),
                                "rx_rate": _mbps(row.get("rx_rate")),
                                "distance": _num(row.get("distance")),
                                "uptime": _seconds(row.get("uptime"))})
        aps = _walk_table(client, UB_WL_STAT, UB_WL_STAT_COLUMNS, max_rows=256)
        for idx, row in aps.items():
            add(row, "ap", {"name": f"AP {idx}",
                            "ccq": _num(row.get("ccq")),
                            "stations": _num(row.get("stations"))})
    if not any(w["kind"] == "client" for w in wifi):
        # لا MIB واي فاي معروفة لهذا النوع: نستخدم جدول التمرير القياسي
        wifi.extend(_read_wifi_bridge(client))
    if not wifi:
        return []
    # إزالة التكرار: نفس MAC قد يظهر في جدول العميل وجدول الراديو
    seen, unique = set(), []
    for item in wifi:
        key = (item["kind"], item["mac"] or item["name"] or item["ssid"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    unique.sort(key=lambda r: (0 if r["kind"] == "client" else 1,
                               -(r["signal"] if isinstance(r["signal"], (int, float)) else -999)))
    return unique


def _read_temperature(client, vendor):
    if vendor == "mikrotik":
        for oid in (MT_HEALTH_TEMP, MT_HEALTH_CPU_TEMP):
            value = _num(client.get_one(oid))
            if value is not None and 0 < value < 150:
                return value
    return None


def _dev_limit(dev, key, default):
    """عتبة الجهاز إن وُجدت، ثم عتبة نوعه، وإلا العتبة العامة من الإعدادات.

    عتبة النوع تُقيَّد بالعتبة العامة فلا تُرخيها: الأشد (الأدنى) يفوز،
    باستثناء sfp_rx_min السالب حيث الأعلى أكثر صرامة.
    """
    value = (dev.get("limits") or {}).get(key)
    if value is not None:
        return value
    kind = str(dev.get("kind") or "").lower()
    kind_value = (THRESHOLDS_DEFAULTS.get(kind) or {}).get(key)
    if isinstance(kind_value, (int, float)) and isinstance(default, (int, float)):
        if key == "sfp_rx_min":
            return max(kind_value, default)
        return min(kind_value, default)
    return default


def _sensor_number(raw, scale=1.0):
    value = _num(raw)
    if value is None:
        match = re.search(r"-?\d+(?:\.\d+)?", str(raw or ""))
        value = _num(match.group(0)) if match else None
    if value is None:
        return None
    try:
        return round(float(value) * float(scale or 1.0), 4)
    except (TypeError, ValueError, OverflowError):
        return None


def _sensor_state(value, cfg):
    if not isinstance(value, (int, float)):
        return "unknown"
    warn, crit = float(cfg.get("warn") or 0), float(cfg.get("crit") or 0)
    low = bool(cfg.get("low"))
    if crit and ((low and value <= crit) or (not low and value >= crit)):
        return "critical"
    if warn and ((low and value <= warn) or (not low and value >= warn)):
        return "warning"
    return "ok"


def _read_custom_sensors(client, sensors):
    """يقرأ OIDs المعرّفة من المستخدم دفعة واحدة ويحسب حالتها."""
    if not sensors:
        return []
    try:
        values = client.get([s["oid"] for s in sensors])
    except (SNMPError, OSError):
        return []
    out = []
    for s in sensors:
        raw = values.get(s["oid"])
        if raw is None:
            raw = values.get("." + s["oid"])
        value = _sensor_number(raw, s.get("scale"))
        out.append({"name": s["name"], "oid": s["oid"],
                    "unit": s.get("unit") or "", "raw": str(raw) if raw is not None else None,
                    "value": value, "state": _sensor_state(value, s)})
    return out


def _store_sensor_samples(now, name, sensors):
    rows = [(now, name, s["name"], s["value"], s["state"])
            for s in sensors if isinstance(s.get("value"), (int, float))]
    if rows:
        try:
            db_execmany("INSERT INTO sensor_samples VALUES (?,?,?,?,?)", rows)
        except Exception as e:
            log(f"تعذر حفظ عينات المستشعرات: {e}")


ARP_KINDS = {"router", "mikrotik", "routeros", "wifi", "ap", "ubiquiti", "ubnt", "wireless"}
WIFI_LOCK = threading.Lock()
ROUTER_NAMES = {"at": 0.0, "map": {}}   # من ARP و DHCP في راوتر مايكروتك
CLIENT_FIELDS = ("ssid", "signal", "noise", "snr", "tx_rate", "rx_rate", "ccq", "distance",
                 "freq", "band", "tx_bytes", "rx_bytes", "uptime")
LEFT_AFTER = 2   # عدد القراءات الناجحة المتتالية التي يغيب فيها العميل ليُعد غادر


def refresh_router_names(now):
    if not DISC_ON or now - ROUTER_NAMES["at"] < 300:
        return
    ROUTER_NAMES["at"] = now
    try:
        import discover
        ROUTER_NAMES["map"] = discover.fetch_names(DISC)
    except Exception as e:
        log(f"تعذر جلب أسماء الأجهزة من الراوتر: {e}")


def mac_directory():
    """MAC -> {ip, name} من DHCP الراوتر وجداول ARP المقروءة عبر SNMP."""
    found = {mac: dict(v) for mac, v in ROUTER_NAMES["map"].items()}
    with SNMP_LOCK:
        tables = [dict(s.get("arp") or {}) for s in SNMP_STATE.values()]
    for table in tables:
        for mac, ip in table.items():
            item = found.setdefault(mac, {"ip": "", "name": ""})
            item["ip"] = item["ip"] or ip
    return found


def note_new_macs(ap, current, directory, old, now):
    """يسجّل العناوين التي لم تُرَ من قبل وينبّه إليها. يُستدعى تحت WIFI_LOCK."""
    seen = {r[0] for r in db_exec("SELECT mac FROM known_macs")}
    fresh = [mac for mac in current if mac not in seen]
    if not fresh:
        return
    elsewhere = {r[0] for r in db_exec("SELECT DISTINCT mac FROM wifi_clients")}
    db_execmany("INSERT INTO known_macs(mac,label,known,first_seen) VALUES (?,?,?,?)",
                [(mac, "", 0, now) for mac in fresh])
    # أول قراءة للنقطة هي خط الأساس: لا ننبّه عمّن كان متصلاً قبل بدء المتابعة
    if not old:
        return
    fresh = [mac for mac in fresh if mac not in elsewhere]
    if not fresh or suppressed(ap):
        return
    lines = []
    for mac in fresh:
        known = directory.get(mac) or {}
        ip = current[mac].get("ip") or known.get("ip") or ""
        label = known.get("name") or current[mac].get("name") or "بلا اسم"
        lines.append(f"• {label} — {ip or 'IP غير معروف'} — {mac}")
        log_event(now, ap, ip or mac, "new_client")
    more = f"\n... و{len(lines) - 10} غيرها" if len(lines) > 10 else ""
    notify(f"📶 جهاز غير معروف اتصل بـ {ap}\n" + "\n".join(lines[:10]) + more +
           f"\nالوقت: {now_str()}", "new_client")


def mac_labels():
    """MAC -> (الاسم الذي أعطاه المستخدم، هل عُلّم معروفاً)."""
    return {r[0]: (r[1] or "", bool(r[2]))
            for r in db_exec("SELECT mac,label,known FROM known_macs")}


def track_wifi(ap, wifi, arp, now):
    """يحفظ من اتصل بالنقطة ومن غادرها. يُستدعى بعد كل قراءة SNMP ناجحة فقط."""
    directory = mac_directory()
    with LOCK:
        infra_ips = {d["ip"] for d in DEVS.values()}
    current = {w["mac"]: w for w in wifi if w.get("kind") == "client" and w.get("mac")
               and arp.get(w["mac"]) not in infra_ips
               and w.get("mac") not in {""}}
    with WIFI_LOCK:
        old = {r[0]: r for r in db_exec(
            "SELECT mac,ip,name,first_seen,since,last_seen,missed,details "
            "FROM wifi_clients WHERE ap=?", (ap,))}
        note_new_macs(ap, current, directory, old, now)
        inserts, updates = [], []
        for mac, w in current.items():
            known = directory.get(mac) or {}
            row = old.get(mac)
            ip = w.get("ip") or arp.get(mac) or known.get("ip") or (row[1] if row else "")
            label = known.get("name") or w.get("name") or (row[2] if row else "")
            details = json.dumps({k: w.get(k) for k in CLIENT_FIELDS
                                  if w.get(k) not in (None, "")}, ensure_ascii=False)
            if row:
                since = now if row[6] >= LEFT_AFTER else row[4]
                updates.append((ip, label, since, now, 0, details, ap, mac))
            else:
                inserts.append((ap, mac, ip, label, now, now, now, 0, details))
        gone = [(row[6] + 1, ap, mac) for mac, row in old.items() if mac not in current]
        if inserts:
            db_execmany("INSERT INTO wifi_clients(ap,mac,ip,name,first_seen,since,last_seen,"
                        "missed,details) VALUES (?,?,?,?,?,?,?,?,?)", inserts)
        if updates:
            db_execmany("UPDATE wifi_clients SET ip=?,name=?,since=?,last_seen=?,missed=?,"
                        "details=? WHERE ap=? AND mac=?", updates)
        if gone:
            db_execmany("UPDATE wifi_clients SET missed=? WHERE ap=? AND mac=?", gone)


def poll_device(name, force=False):
    """يستعلم جهازاً واحداً عبر SNMP ويحدّث الحالة والرسوم والتنبيهات."""
    with LOCK:
        dev = DEVS.get(name)
        dev = dict(dev) if dev else None
    if not dev:
        return {"ok": False, "error": "لم أجد الجهاز"}
    silent = suppressed(name)
    now = time.time()
    community, port, timeout, retries = _snmp_credentials(dev)
    state_prev = SNMP_STATE.get(name) or {}
    try:
        client = SNMPClient(dev["ip"], community, port=port,
                            timeout=timeout, retries=retries)
        sysvals = client.get(list(SYS_OIDS.values()))
        sysmap = {key: sysvals.get(oid) for key, oid in SYS_OIDS.items()}
        descr = sysmap.get("descr")
        if descr is None and not sysmap.get("objectid"):
            raise SNMPTimeout("لا استجابة SNMP")
        vendor = _detect_vendor(descr, sysmap.get("objectid"), dev.get("profile"))
        cpu = _read_cpu(client, vendor)
        memory = _read_memory(client)
        interfaces, new_prev, total_in, total_out = _read_interfaces(
            client, SNMP_PREV.get(name, {}), now)
        sfp = _read_optical(client, vendor)
        wifi = _read_wifi(client, vendor)
        kind = (dev.get("kind") or "").lower()
        arp = _read_arp(client) if kind in ARP_KINDS or wifi else {}
        temp = _read_temperature(client, vendor)
        custom_sensors = _read_custom_sensors(
            client, (dev.get("limits") or {}).get("sensors") or [])
        sysmap["uptime_ticks"] = _num(sysmap.get("uptime"))
        sysmap["uptime_seconds"] = round((sysmap["uptime_ticks"] or 0) / 100) if sysmap.get("uptime_ticks") else None
        sysmap["descr"] = str(descr or "")
        sysmap["name"] = str(sysmap.get("name") or "")
        sysmap["location"] = str(sysmap.get("location") or "")
        sysmap["contact"] = str(sysmap.get("contact") or "")
        sysmap["objectid"] = str(sysmap.get("objectid") or "")
        client.close()
    except (SNMPError, OSError, ValueError) as e:
        err = str(e) or "تعذر الاستعلام"
        with SNMP_LOCK:
            prev = SNMP_STATE.get(name)
            if prev:
                prev = dict(prev)
                prev.update({"at": now, "ok": False, "error": err})
            else:
                prev = {"at": now, "ok": False, "error": err, "summary": {}}
            SNMP_STATE[name] = prev
        return {"ok": False, "error": err, "at": now}

    # نقارن بآخر قراءة ناجحة حتى لو تخللها استعلام فاشل
    track_snmp_changes(dev, state_prev, sysmap.get("uptime_seconds"), interfaces, now)

    port_alerts = []
    prev_state = state_prev if state_prev.get("ok") else {}
    prev_interfaces = {r["name"]: r for r in (prev_state.get("interfaces") or [])}
    for row in interfaces:
        before = prev_interfaces.get(row["name"])
        if before and before.get("oper") == 1 and row.get("oper") != 1 and row.get("admin") == 1:
            key = row["name"]
            if not silent and _alert_ready("port_down", name, key):
                port_alerts.append(row)

    cpu_hits = int(state_prev.get("cpu_hits") or 0)
    cpu_warn = _dev_limit(dev, "cpu_warn",
                          _as_int(SNMP.get("cpu_warn", 85), 85, 1))
    if cpu is not None and cpu >= cpu_warn:
        cpu_hits += 1
    else:
        cpu_hits = 0
    if cpu_hits >= 2 and not silent and _alert_ready("high_cpu", name):
        log_event(now, name, dev["ip"], "high_cpu")
        notify(f"🔥 حمل معالج مرتفع: {name} ({dev['ip']})\n"
               f"CPU: {cpu}% (الحد {cpu_warn}%)\nالوقت: {now_str()}", "high_cpu")

    mem_pct = (memory or {}).get("pct")
    mem_hits = int(state_prev.get("mem_hits") or 0)
    mem_warn = _dev_limit(dev, "mem_warn",
                          _as_int(SNMP.get("mem_warn", 85), 85, 1))
    if isinstance(mem_pct, (int, float)) and mem_pct >= mem_warn:
        mem_hits += 1
    else:
        mem_hits = 0
    if mem_hits >= 2 and not silent and _alert_ready("high_mem", name):
        log_event(now, name, dev["ip"], "high_mem")
        notify(f"🧠 استخدام ذاكرة مرتفع: {name} ({dev['ip']})\n"
               f"الذاكرة: {mem_pct}% (الحد {mem_warn}%)\nالوقت: {now_str()}", "high_mem")

    rtt = dev.get("rtt")
    rtt_hits = int(state_prev.get("rtt_hits") or 0)
    rtt_warn = _dev_limit(dev, "rtt_warn",
                          _as_range(SNMP.get("rtt_warn", 200.0), 200.0, 1, 600000))
    if isinstance(rtt, (int, float)) and rtt >= rtt_warn:
        rtt_hits += 1
    else:
        rtt_hits = 0
    if rtt_hits >= 2 and not silent and _alert_ready("high_rtt", name):
        log_event(now, name, dev["ip"], "high_rtt")
        notify(f"🐢 تأخير اتصال مرتفع: {name} ({dev['ip']})\n"
               f"RTT: {round(rtt)} ms (الحد {round(rtt_warn)} ms)\nالوقت: {now_str()}",
               "high_rtt")

    sfp_min = _dev_limit(dev, "sfp_rx_min",
                         _as_range(SNMP.get("sfp_rx_min", -20.0), -20.0, -60, 10))
    prev_sfp = {r["name"]: r for r in (state_prev.get("sfp") or [])}
    for row in sfp:
        rx = row.get("rx")
        before = prev_sfp.get(row["name"]) or {}
        low_now = (row.get("rx_loss") or
                   (isinstance(rx, (int, float)) and -60 <= rx <= sfp_min))
        was_low = (before.get("rx_loss") or
                   (isinstance(before.get("rx"), (int, float)) and -60 <= before.get("rx") <= sfp_min))
        if low_now and not was_low and not silent and _alert_ready("sfp_low", name, row["name"]):
            log_event(now, name, dev["ip"], "sfp_low")
            notify(f"🔻 ضعف إشارة SFP: {name} ({dev['ip']})\n"
                   f"المنفذ: {row['name']} | الاستقبال: {rx} dBm (الحد {sfp_min} dBm)\n"
                   f"الوقت: {now_str()}", "sfp_low")

    prev_sensors = {r["name"]: r for r in (prev_state.get("sensors") or [])}
    sensor_alerts = []
    for row in custom_sensors:
        before = prev_sensors.get(row["name"]) or {}
        previous = before.get("state") or "unknown"
        current = row["state"]
        if previous == current:
            continue
        recovering = previous in ("warning", "critical") and current == "ok"
        key = ("recovered:" if recovering else "") + row["name"]
        if silent or not _alert_ready("custom_sensor", name, key):
            continue
        shown = row["value"]
        shown = "—" if shown is None else str(shown) + (row["unit"] or "")
        label = "✅ عاد مستشعر إلى الوضع الطبيعي" if recovering else "⚠️ تغيّر حالة مستشعر مخصص"
        sensor_alerts.append((label, row, previous, current, shown))
        log_event(now, name, dev["ip"], "custom_sensor")
        notify(f"{label}: {name} ({dev['ip']})\n"
               f"المستشعر: {row['name']} | القيمة: {shown} | "
               f"الحالة: {current} (كان {previous})\nالوقت: {now_str()}",
               "custom_sensor")

    _store_sensor_samples(now, name, custom_sensors)
    try:
        track_wifi(name, wifi, arp, now)
    except Exception as e:
        log(f"تعذر حفظ المتصلين بـ {name}: {e}")

    if port_alerts:
        log_event(now, name, dev["ip"], "port_down")
        lines = "\n".join(
            f"• {r['name']} — السرعة {r['speed']} Mbps" for r in port_alerts[:12])
        more = f"\n... و{len(port_alerts) - 12} منفذاً آخر" if len(port_alerts) > 12 else ""
        notify(f"🔌 سقط منفذ/منافذ في {name} ({dev['ip']})\n{lines}{more}\n"
               f"الوقت: {now_str()}", "port_down")

    history = SNMP_HISTORY.get(name)
    if history is None:
        history = deque(maxlen=_as_int(SNMP.get("history_points", 120), 120, 10))
        SNMP_HISTORY[name] = history
    history.append((now, total_in, total_out))

    up_ports = sum(1 for r in interfaces if r.get("oper") == 1)
    result = {
        "at": now, "ok": True, "error": "",
        "sys": sysmap, "vendor": vendor,
        "cpu": cpu, "cpu_hits": cpu_hits, "mem": memory,
        "mem_hits": mem_hits, "temp": temp,
        "interfaces": interfaces, "sfp": sfp, "wifi": wifi, "arp": arp,
        "sensors": custom_sensors, "rtt": rtt, "rtt_hits": rtt_hits,
        "limits": {"cpu_warn": cpu_warn, "mem_warn": mem_warn,
                   "rtt_warn": rtt_warn, "sfp_rx_min": sfp_min},
        "total": {"in_bps": total_in, "out_bps": total_out},
        "summary": {
            "at": now, "ok": True, "cpu": cpu, "mem_pct": mem_pct, "rtt": rtt,
            "temp": temp, "uptime": sysmap.get("uptime_seconds"),
            "sysname": sysmap.get("name") or "",
            "descr": sysmap.get("descr") or "",
            "vendor": vendor,
            "ports": len(interfaces), "ports_up": up_ports,
            "wifi": len(wifi), "sfp": len(sfp), "sensors": len(custom_sensors),
            "sensor_state": ("critical" if any(s["state"] == "critical" for s in custom_sensors)
                             else "warning" if any(s["state"] == "warning" for s in custom_sensors)
                             else "ok"),
            "in_bps": total_in, "out_bps": total_out,
            "max_temp": max([r.get("temp") for r in sfp if isinstance(r.get("temp"), (int, float))] or [temp or 0]) or None,
        },
    }
    with SNMP_LOCK:
        SNMP_STATE[name] = result
        SNMP_PREV[name] = new_prev
    return result


def snmp_candidates():
    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    out = []
    for d in devs:
        mode = (d.get("snmp") or "auto").lower()
        if mode in ("off", "0", "no", "false"):
            continue
        kind = (d.get("kind") or "").lower()
        if mode in ("on", "1", "yes", "true"):
            out.append(d)
        elif kind not in ("internet", "isp", "dvr", "camera", "printer"):
            out.append(d)
    return out


def poll_all(force=False):
    if not SNMP_ON:
        return {"ok": False, "error": "SNMP متوقف من الإعدادات"}
    if not SNMP_POLL_LOCK.acquire(False):
        return {"ok": False, "error": "استعلام SNMP قيد التنفيذ"}
    try:
        devs = snmp_candidates()
        with SNMP_LOCK:
            queued = [(d["name"], d["ip"]) for d in devs]
            SNMP_POLL_STATE.update({"running": True, "started": time.time(),
                                    "finished": 0.0, "done": 0, "total": len(queued),
                                    "ok": 0, "error": ""})
        ok = 0
        if queued:
            def one(item):
                return poll_device(item[0], force=force)
            with ThreadPoolExecutor(max_workers=min(8, len(queued))) as ex:
                for result in ex.map(one, queued):
                    if result.get("ok"):
                        ok += 1
                    with SNMP_LOCK:
                        SNMP_POLL_STATE["done"] += 1
                        SNMP_POLL_STATE["ok"] = ok
        with SNMP_LOCK:
            SNMP_POLL_STATE.update({"running": False, "finished": time.time(),
                                    "ok": ok})
        bump_status()
        return {"ok": True, "total": len(queued), "responded": ok}
    finally:
        SNMP_POLL_LOCK.release()


def snmp_loop():
    time.sleep(15)
    last = 0.0
    while True:
        try:
            if SNMP_ON:
                interval = _as_int(SNMP.get("poll_seconds", 60), 60, 10)
                if last == 0 or time.time() - last >= interval:
                    last = time.time()
                    refresh_router_names(last)
                    poll_all()
        except Exception as e:
            log(f"خطأ في استعلام SNMP: {e}")
        time.sleep(5)


def snmp_summary(name):
    with SNMP_LOCK:
        state = SNMP_STATE.get(name)
        if not state:
            return None
        summary = dict(state.get("summary") or {})
        summary["ok"] = bool(state.get("ok"))
        summary["error"] = state.get("error") or ""
        summary["at"] = state.get("at")
        return summary


def snmp_history(name):
    points = SNMP_HISTORY.get(name)
    if not points:
        return []
    return [[round(ts, 1), in_bps, out_bps] for ts, in_bps, out_bps in points]


def snmp_snapshot(name):
    with SNMP_LOCK:
        state = SNMP_STATE.get(name)
        if not state:
            return None
        return copy.deepcopy(state)


def active_alerts():
    """يجمع المشاكل الحالية من ping وSNMP في قائمة مركز التنبيهات."""
    now = time.time()
    maint = maintenance_map()
    ack_map = {}
    try:
        for r in db_exec("SELECT key, status, note, at, updated_at, name FROM alert_acks"):
            ack_map[r[0]] = {
                "status": r[1] or "acknowledged",
                "note": r[2] or "",
                "at": r[3],
                "updated_at": r[4] or r[3],
                "name": r[5] or "",
            }
    except Exception:
        try:
            ack_map = {r[0]: {"status": "acknowledged", "note": "", "at": r[2], "updated_at": r[2], "name": r[1] or ""}
                       for r in db_exec("SELECT key, name, at FROM alert_acks")}
        except Exception:
            ack_map = {}
    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    with SNMP_LOCK:
        states = {n: dict(s) for n, s in SNMP_STATE.items()}
    global_cpu = _as_int(SNMP.get("cpu_warn", 85), 85, 1)
    global_mem = _as_int(SNMP.get("mem_warn", 85), 85, 1)
    global_rtt = _as_range(SNMP.get("rtt_warn", 200.0), 200.0, 1, 600000)
    global_sfp = _as_range(SNMP.get("sfp_rx_min", -20.0), -20.0, -60, 10)
    alerts = []
    try:
        causes = dict(db_exec("SELECT name,cause FROM incidents WHERE kind='device' "
                              "AND ended IS NULL"))
    except Exception:
        causes = {}

    def add(key, d, severity, etype, message, since, detail=""):
        ack = ack_map.get(key) or {}
        alerts.append({
            "key": key, "name": d["name"], "ip": d["ip"],
            "group": d.get("group") or "—", "severity": severity,
            "type": etype, "message": message, "since": since,
            "duration": max(0, now - since) if since else 0,
            "detail": detail, "acked": key in ack_map,
            "ack_status": ack.get("status") or "",
            "ack_note": ack.get("note") or "",
            "ack_at": ack.get("updated_at") or ack.get("at"),
        })

    for d in devs:
        name = d["name"]
        if name in maint:
            continue
        if d["eff"] == "down":
            add("device:" + name, d, "critical", "device_down",
                "الجهاز لا يستجيب للـ ping", d.get("down_at") or d.get("since"),
                "السبب المرجّح: " + causes.get(name, "قيد التشخيص"))
        elif d["eff"] == "unreachable":
            add("unreachable:" + name, d, "warning", "unreachable",
                "لا يمكن الوصول إليه بسبب توقف جهاز أعلى", d.get("since"),
                "تابع الجهاز الأب: " + (d.get("parent") or "—"))
        if d["eff"] in ("down", "unreachable", "unknown"):
            continue
        st = states.get(name)
        if not st or not st.get("ok"):
            continue
        cpu_warn = _dev_limit(d, "cpu_warn", global_cpu)
        mem_warn = _dev_limit(d, "mem_warn", global_mem)
        rtt_warn = _dev_limit(d, "rtt_warn", global_rtt)
        sfp_min = _dev_limit(d, "sfp_rx_min", global_sfp)
        cpu = st.get("cpu")
        if isinstance(cpu, (int, float)) and cpu >= cpu_warn:
            add("cpu:" + name, d, "warning", "high_cpu",
                "ارتفاع حمل المعالج", st.get("at") or now,
                f"CPU: {round(cpu)}% (الحد {cpu_warn}%)")
        mem_pct = st.get("mem_pct")
        if isinstance(mem_pct, (int, float)) and mem_pct >= mem_warn:
            add("mem:" + name, d, "warning", "high_mem",
                "ارتفاع استخدام الذاكرة", st.get("at") or now,
                f"الذاكرة: {mem_pct}% (الحد {mem_warn}%)")
        rtt = d.get("rtt")
        if isinstance(rtt, (int, float)) and rtt >= rtt_warn:
            add("rtt:" + name, d, "warning", "high_rtt",
                "ارتفاع تأخير الاتصال", st.get("at") or now,
                f"RTT: {round(rtt)} ms (الحد {round(rtt_warn)} ms)")
        down_ports = []
        for r in (st.get("interfaces") or []):
            if (r.get("admin") == 1 and r.get("oper") != 1 and
                    ((r.get("in_octets") or 0) > 0 or (r.get("out_octets") or 0) > 0)):
                down_ports.append(r)
        for r in down_ports[:8]:
            add("port:" + name + ":" + str(r.get("name")), d, "warning", "port_down",
                "منفذ مستخدم متوقف: " + str(r.get("name")), st.get("at") or now,
                "السرعة: " + str(r.get("speed") or "—") + " Mbps")
        if len(down_ports) > 8:
            add("ports:" + name, d, "warning", "port_down",
                f"منافذ متوقفة إضافية: {len(down_ports) - 8}", st.get("at") or now)
        for r in (st.get("sfp") or []):
            rx = r.get("rx")
            low = r.get("rx_loss") or (isinstance(rx, (int, float)) and -60 <= rx <= sfp_min)
            if low:
                add("sfp:" + name + ":" + str(r.get("name")), d, "critical",
                    "sfp_low", "ضعف إشارة SFP: " + str(r.get("name")),
                    st.get("at") or now,
                    "الاستقبال: " + str(rx) + " dBm (الحد " + str(sfp_min) + " dBm)")
        for r in (st.get("sensors") or []):
            if r.get("state") not in ("warning", "critical"):
                continue
            shown = r.get("value")
            shown = "—" if shown is None else str(shown) + (r.get("unit") or "")
            add("sensor:" + name + ":" + str(r.get("name")), d,
                "critical" if r.get("state") == "critical" else "warning",
                "custom_sensor", "مستشعر مخصص: " + str(r.get("name")),
                st.get("at") or now,
                f"القيمة: {shown} | الحالة: {r.get('state')}")

    order = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(key=lambda a: (order.get(a["severity"], 9), -a["duration"], a["name"]))
    return {
        "at": now, "alerts": alerts,
        "counts": {
            "total": len(alerts),
            "critical": sum(1 for a in alerts if a["severity"] == "critical"),
            "warning": sum(1 for a in alerts if a["severity"] == "warning"),
            "unacked": sum(1 for a in alerts if not a["acked"]),
        },
        "maintenance": [{"name": n, "until": u} for n, u in sorted(maint.items())],
    }


# ---------------------------------------------------------------- لوحة التحكم
app = Flask(__name__)
try:
    app.json.ensure_ascii = False
except Exception:
    pass
app.register_blueprint(pwa_bp)


def _rate_limit_reply(rec):
    """استجابة الحظر المؤقت مع ترويسة Retry-After."""
    left = max(1, int(rec["until"] - time.time()))
    return Response("محاولات دخول كثيرة — حاول بعد قليل", 429,
                    {"Retry-After": str(left)})


def _trusted_request_host():
    """يمنع هجمات DNS rebinding بقبول أسماء المضيف المعروفة فقط."""
    host = (request.host or "").strip().lower()
    if host.startswith("[") and "]" in host:
        name = host[1:host.index("]")]
    else:
        name = host.rsplit(":", 1)[0] if ":" in host else host
    if not name:
        return False
    # هجوم DNS rebinding يحتاج اسم نطاق، لذلك أي عنوان IP مباشر آمن. هذا يشمل
    # عنوان المضيف خلف Docker أو NAT الذي لا تستطيع الحاوية اكتشافه بنفسها.
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    allowed = {"localhost", socket.gethostname().lower()}
    allowed.add(str((CFG.get("dashboard") or {}).get("host") or "").strip().lower())
    # أسماء إضافية (نطاق خلف وكيل، اسم mDNS…) مفصولة بفواصل
    allowed.update(h.strip().lower() for h in
                   os.environ.get("NABD_ALLOWED_HOSTS", "").split(","))
    return name in allowed


def _session_cookie():
    # اسم لكل منفذ حتى لا تتصادم نسختان على المضيف نفسه
    return f"nabd_session_{DASH_PORT}"


def _bearer_token():
    """يقرأ رمز API من ترويسة Authorization: Bearer أو X-API-Token."""
    authz = request.headers.get("Authorization", "")
    if authz.lower().startswith("bearer "):
        return authz[7:].strip()
    return request.headers.get("X-API-Token", "").strip()


TOKEN_ROLES = {}


def token_role(token):
    """دور رمز API صالح غير منتهٍ، أو None. يحدّث آخر استعمال."""
    if not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()
    now = time.time()
    cached = TOKEN_ROLES.get(digest)
    if cached and cached[1] and cached[1] > now and now - cached[2] < 30:
        return cached[0]
    try:
        rows = db_exec("SELECT role, expires FROM api_tokens WHERE token_hash=?", (digest,))
    except Exception:
        return None
    if not rows:
        return None
    role, expires = rows[0]
    if expires and expires <= now:
        return None
    TOKEN_ROLES[digest] = (role, expires, now)
    try:
        db_exec("UPDATE api_tokens SET last_used=? WHERE token_hash=?", (now, digest))
    except Exception:
        pass
    return role


def _blocked_reply(ip):
    now = time.time()
    with AUTH_FAIL_LOCK:
        rec = AUTH_FAILS.get(ip)
        if rec and rec["until"] > now:
            return _rate_limit_reply(rec)
    return None


def _record_failure(ip):
    """يعدّ محاولة بكلمة مرور خاطئة، ويعيد رد الحظر عند بلوغ الحد."""
    now = time.time()
    with AUTH_FAIL_LOCK:
        # تنظيف خفيف لذاكرة العناوين القديمة
        if len(AUTH_FAILS) > 500:
            for k in list(AUTH_FAILS):
                v = AUTH_FAILS[k]
                if v["until"] <= now and (not v["times"] or
                                          now - v["times"][-1] > AUTH_WINDOW_SECONDS):
                    AUTH_FAILS.pop(k, None)
        rec = AUTH_FAILS.setdefault(ip, {"until": 0.0, "times": deque()})
        times = rec["times"]
        times.append(now)
        while times and now - times[0] > AUTH_WINDOW_SECONDS:
            times.popleft()
        if len(times) < AUTH_MAX_FAILS:
            return None
        rec["until"] = now + AUTH_BLOCK_SECONDS
        times.clear()
    log(f"حظر مؤقت للعنوان {ip} — محاولات دخول فاشلة متكررة")
    return _rate_limit_reply(rec)


def _audit_login(ip, action, details=""):
    """يسجل محاولات الدخول الفاشلة والمحظورة في سجل التدقيق."""
    try:
        db_exec("INSERT INTO audit_log(ts,role,ip,action,target,details) "
                "VALUES (?,?,?,?,?,?)",
                (time.time(), "", ip or "-", action, "", str(details)[:300]))
    except Exception:
        pass


# ---------------------------------------------------------------- MFA (TOTP)
MFA_PENDING = {}


def totp_code(secret, at=None, step=30, digits=6):
    """رمز TOTP قياسي (RFC 6238) من مفتاح base32."""
    raw = "".join(str(secret or "").split()).upper()
    if not raw:
        return ""
    try:
        key = base64.b32decode(raw + "=" * ((8 - len(raw) % 8) % 8))
    except Exception:
        return ""
    counter = int((time.time() if at is None else at) // step)
    mac = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    val = (int.from_bytes(mac[off:off + 4], "big") & 0x7FFFFFFF) % (10 ** digits)
    return str(val).zfill(digits)


def totp_verify(secret, code, window=1):
    """يتحقق من الرمز مع تسامح ±نافذة زمنية، لمقاومة فرق الساعة."""
    code = str(code or "").strip().replace(" ", "")
    if not secret or not code.isdigit():
        return False
    now = time.time()
    return any(hmac.compare_digest(totp_code(secret, at=now + w * 30), code)
               for w in range(-window, window + 1))


@app.before_request
def _auth():
    g.role = auth.ADMIN
    if request.endpoint in ("healthz", "favicon", "pwa.manifest", "pwa.service_worker",
                            "pwa.icon", "pwa.icon_maskable"):
        return None
    if not _trusted_request_host():
        return Response("اسم المضيف غير مسموح به", 421)
    if not DASH_PW or request.endpoint in ("login_page", "api_login"):
        return None
    ip = request.remote_addr or "-"
    role = SESSIONS.role(request.cookies.get(_session_cookie()))
    if not role:
        role = token_role(_bearer_token())   # تكاملات API برمز مستقل
        if role:
            g.via = "token"
    if not role:
        blocked = _blocked_reply(ip)
        if blocked:
            return blocked
        basic = request.authorization     # للسكربتات وأدوات المراقبة
        if basic and basic.password is not None:
            role = auth.role_for(basic.password, DASH_PW, VIEWER_PW, OPERATOR_PW)
            if not role:
                return _record_failure(ip) or Response("كلمة المرور خاطئة", 401)
            with AUTH_FAIL_LOCK:
                AUTH_FAILS.pop(ip, None)
    if not role:
        if request.path == "/":
            return redirect("/login")
        return jsonify({"ok": False, "error": "سجّل الدخول أولاً"}), 401
    g.role = role
    if not auth.allowed(role, request.method, request.path):
        return jsonify({"ok": False, "error": "حسابك للمشاهدة فقط"}), 403
    return None


@app.route("/login")
def login_page():
    if not DASH_PW:
        return redirect("/")
    return Response(LOGIN_PAGE)


@app.route("/api/login", methods=["POST"])
def api_login():
    guard = _write_guard()
    if guard:
        return guard
    ip = request.remote_addr or "-"
    blocked = _blocked_reply(ip)
    if blocked:
        _audit_login(ip, "login_blocked", "محاولة دخول أثناء الحظر المؤقت")
        return blocked
    data = request.get_json(silent=True)
    password = str(data.get("password") or "") if isinstance(data, dict) else ""
    role = auth.role_for(password, DASH_PW, VIEWER_PW, OPERATOR_PW)
    if not role:
        _audit_login(ip, "login_failed", "كلمة مرور خاطئة")
        return _record_failure(ip) or (jsonify({"ok": False, "error": "كلمة المرور خاطئة"}), 401)
    if MFA_SECRET:
        code = str(data.get("code") or "") if isinstance(data, dict) else ""
        if not code:
            return jsonify({"ok": False, "mfa_required": True,
                            "error": "أدخل رمز التحقق من تطبيق المصادقة"}), 401
        if not totp_verify(MFA_SECRET, code):
            _audit_login(ip, "login_failed", "رمز تحقق MFA خاطئ")
            return _record_failure(ip) or (jsonify({"ok": False, "mfa_required": True,
                                                    "error": "رمز التحقق خاطئ"}), 401)
    with AUTH_FAIL_LOCK:
        AUTH_FAILS.pop(ip, None)
    resp = jsonify({"ok": True, "role": role})
    resp.set_cookie(_session_cookie(), SESSIONS.create(role), max_age=auth.SESSION_SECONDS,
                    httponly=True, samesite="Strict", secure=request.is_secure)
    return resp


@app.route("/api/logout", methods=["POST"])
def api_logout():
    guard = _write_guard()
    if guard:
        return guard
    SESSIONS.drop(request.cookies.get(_session_cookie()))
    resp = jsonify({"ok": True})
    resp.delete_cookie(_session_cookie())
    return resp


@app.after_request
def _headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Permissions-Policy",
                            "camera=(), microphone=(), geolocation=()")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
        "connect-src 'self'; font-src 'self' data:; object-src 'none'; "
        "base-uri 'self'; form-action 'self'; frame-ancestors 'self'")
    if request.is_secure:
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if request.path.startswith("/static/"):
        # الملفات الثابتة تحمل رقم إصدار في رابطها: كاش طويل آمن
        resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    elif request.path in ("/", "/login") or request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


@app.route("/api/status")
def api_status():
    limit = request.args.get("limit", 40, type=int)
    if limit is None:
        limit = 40
    limit = max(1, min(200, limit))
    with LOCK:
        devs = [
            {k: d[k] for k in ("name", "ip", "kind", "group", "parent", "parent_port", "eff", "rtt",
                               "since", "last_ok", "down_at", "ports", "ports_at",
                               "snmp", "profile", "limits", "fails", "raw")}
            | {"has_snmp_community": bool(d.get("snmp_community"))}
            for d in DEVS.values()
        ]
        net = {k: NET[k] for k in ("state", "since", "down_at", "probes", "probes_up", "ready")}
    maint = maintenance_map()
    by_name = {d["name"]: d for d in devs}
    try:
        causes = dict(db_exec("SELECT name,cause FROM incidents WHERE kind='device' "
                              "AND ended IS NULL"))
    except Exception:
        causes = {}
    for d in devs:
        d["maint_until"] = maint.get(d["name"], 0)
        d["snmp_info"] = snmp_summary(d["name"])
        parent = d.get("parent") or ""
        blocked_by = ""
        cur = parent
        seen = set()
        while cur and cur in by_name and cur not in seen:
            seen.add(cur)
            p = by_name[cur]
            if p.get("raw") == "down" or p.get("eff") == "down":
                blocked_by = cur
                break
            if p.get("eff") == "unreachable":
                # تابع للأعلى حتى نجد السبب الأصلي
                parent2 = p.get("parent") or ""
                if not parent2:
                    blocked_by = cur
                    break
            cur = p.get("parent") or ""
        d["blocked_by"] = blocked_by if d["eff"] == "unreachable" else ""
        if d["eff"] == "down":
            d["reason"] = "لا يستجيب لفحص Ping"
            if d.get("fails"):
                d["reason"] += f" (فشل متتالٍ: {d['fails']})"
            if d.get("down_at"):
                d["down_since_seconds"] = max(0, int(time.time() - d["down_at"]))
        elif d["eff"] == "unreachable":
            d["reason"] = (f"لا يمكن الوصول — الجهاز الأعلى متوقف: {blocked_by}"
                           if blocked_by else "لا يمكن الوصول — جهاز أعلى في المسار متوقف")
        elif d["eff"] == "unknown":
            d["reason"] = "بانتظار أول فحص"
        else:
            d["reason"] = "يستجيب بشكل طبيعي"
            si = d.get("snmp_info") or {}
            if si.get("ok") and si.get("sysname"):
                d["reason"] = f"يستجيب — SNMP: {si.get('sysname')}"
        if d["eff"] in ("down", "unreachable") and causes.get(d["name"]) not in (None, "قيد التشخيص"):
            d["reason"] = "السبب المرجّح: " + causes[d["name"]]
        d.pop("raw", None)
    snmp_list = [d["snmp_info"] for d in devs if d.get("snmp_info")]
    with SNMP_LOCK:
        snmp_poll = dict(SNMP_POLL_STATE)
    snmp_block = {
        "enabled": bool(SNMP_ON),
        "monitored": len(snmp_candidates()),
        "responded": sum(1 for s in snmp_list if s.get("ok")),
        "poll": snmp_poll,
    }
    counts = {"total": len(devs), "up": 0, "down": 0, "unreachable": 0, "unknown": 0}
    for d in devs:
        counts[d["eff"]] = counts.get(d["eff"], 0) + 1
    try:
        rows = db_exec(
            "SELECT ts,name,ip,etype FROM events ORDER BY ts DESC LIMIT ?", (limit,)
        )
    except Exception:
        rows = []
    events = [{"ts": r[0], "name": r[1], "ip": r[2], "type": r[3]} for r in rows]
    return jsonify({
        "now": time.time(),
        "started": STARTED_AT,
        "interval": INTERVAL,
        "live": LIVE_SECONDS,
        "version": VERSION,
        "counts": counts,
        "net": net,
        "snmp": snmp_block,
        "alerts": alert_counts(),
        "auth": bool(DASH_PW),
        "role": g.role,
        "devices": devs,
        "events": events,
    })


@app.route("/api/metrics/<name>")
def api_metrics(name):
    rng = request.args.get("range", "24h")
    if rng not in SAMPLE_RANGES:
        return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
    return jsonify(metrics_series(name, rng))


def _prom_escape(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


@app.route("/metrics")
def prometheus_metrics():
    """تصدير مقاييس بصيغة Prometheus نصية لجمعها في Grafana وغيرها."""
    lines = []

    def add(name, help_text, metric_type, samples):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {metric_type}")
        for labels, value in samples:
            label_txt = ""
            if labels:
                label_txt = "{" + ",".join(
                    f'{k}="{_prom_escape(v)}"' for k, v in labels.items()) + "}"
            lines.append(f"{name}{label_txt} {value}")

    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    with SNMP_LOCK:
        states = {n: dict(s) for n, s in SNMP_STATE.items() if s.get("ok")}

    add("nabd_up", "Nabd monitoring process is running", "gauge", [({}, 1)])
    add("nabd_build_info", "Nabd version information", "gauge",
        [({"version": VERSION}, 1)])
    add("nabd_device_up",
        "Effective device state (1=up, 0=down/unreachable/unknown)", "gauge",
        [({"name": d["name"], "kind": d.get("kind") or "device",
           "group": d.get("group") or ""}, 1 if d["eff"] == "up" else 0)
         for d in devs])
    add("nabd_device_rtt_ms", "Last measured RTT in milliseconds", "gauge",
        [({"name": d["name"]}, round(d["rtt"], 1))
         for d in devs if isinstance(d.get("rtt"), (int, float))])
    add("nabd_device_cpu_percent", "SNMP CPU usage percentage", "gauge",
        [({"name": n}, round(s["summary"]["cpu"], 1))
         for n, s in states.items()
         if isinstance((s.get("summary") or {}).get("cpu"), (int, float))])
    add("nabd_device_memory_percent", "SNMP memory usage percentage", "gauge",
        [({"name": n}, round(s["summary"]["mem_pct"], 1))
         for n, s in states.items()
         if isinstance((s.get("summary") or {}).get("mem_pct"), (int, float))])
    add("nabd_device_traffic_in_bps", "Inbound traffic bits per second", "gauge",
        [({"name": n}, round(s["summary"]["in_bps"], 1))
         for n, s in states.items()
         if isinstance((s.get("summary") or {}).get("in_bps"), (int, float))])
    add("nabd_device_traffic_out_bps", "Outbound traffic bits per second", "gauge",
        [({"name": n}, round(s["summary"]["out_bps"], 1))
         for n, s in states.items()
         if isinstance((s.get("summary") or {}).get("out_bps"), (int, float))])
    total = {"up": 0, "down": 0, "unreachable": 0, "unknown": 0}
    for d in devs:
        total[d["eff"]] = total.get(d["eff"], 0) + 1
    add("nabd_devices_total", "Devices by effective state", "gauge",
        [({"state": k}, v) for k, v in total.items()])
    try:
        alerts = active_alerts()
        counts = alerts.get("counts") or {}
        add("nabd_alerts_active", "Active alerts by severity", "gauge",
            [({"severity": k}, counts.get(k, 0))
             for k in ("critical", "warning", "unacked")])
        add("nabd_maintenance_active", "Devices under maintenance", "gauge",
            [({}, len(alerts.get("maintenance") or []))])
    except Exception:
        pass
    return Response("\n".join(lines) + "\n",
                    mimetype="text/plain; version=0.0.4; charset=utf-8")


@app.route("/api/reports")
def api_reports():
    rng = request.args.get("range", "24h")
    if rng not in SAMPLE_RANGES:
        return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
    return jsonify(sla_report(rng))


@app.route("/api/summary")
def api_summary():
    rng = request.args.get("range", "24h")
    if rng not in SAMPLE_RANGES:
        return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
    return jsonify(smart_summary(rng))


@app.route("/api/reports/export")
def api_reports_export():
    rng = request.args.get("range", "24h")
    if rng not in SAMPLE_RANGES:
        return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
    fmt = str(request.args.get("format") or "csv").lower()
    rep = sla_report(rng) or {"devices": [], "summary": {}, "top_down": []}
    if fmt in ("pdf", "html", "print"):
        s = rep.get("summary") or {}
        rows = rep.get("devices") or []
        top = rep.get("top_down") or []
        def esc(v):
            return str(v if v is not None else "—").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        def pct(v): return "—" if v is None else f"{v}%"
        def sec(v): return "—" if v in (None, "") else fmt_dur(float(v))
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        tr = []
        for d in rows:
            tr.append("<tr>" + "".join(f"<td>{esc(x)}</td>" for x in [
                d.get("name"), d.get("ip"), d.get("group"), pct(d.get("pct")),
                d.get("avg_rtt"), d.get("outages"), sec(d.get("downtime")),
                sec(d.get("mttr")), sec(d.get("mtbf")), d.get("samples")]) + "</tr>")
        top_tr = []
        for d in top:
            top_tr.append("<tr>" + "".join(f"<td>{esc(x)}</td>" for x in [
                d.get("name"), d.get("group"), d.get("outages"), sec(d.get("downtime")),
                sec(d.get("mttr")), pct(d.get("pct"))]) + "</tr>")
        html = f"""<!doctype html><html lang=ar dir=rtl><head><meta charset=utf-8>
<title>تقرير SLA - نبض</title>
<style>
body{{font-family:Tahoma,Arial,sans-serif;margin:24px;color:#111;background:#fff}}
h1{{margin:0 0 6px;font-size:22px}} .mut{{color:#555;font-size:13px;margin-bottom:16px}}
.cards{{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}}
.card{{border:1px solid #ccd3dd;border-radius:10px;padding:10px 14px;min-width:140px}}
.card b{{display:block;font-size:20px;margin-top:4px}}
table{{width:100%;border-collapse:collapse;font-size:12px;margin-top:10px}}
th,td{{border:1px solid #d6dce5;padding:6px 8px;text-align:right;white-space:nowrap}}
th{{background:#f3f6fa}} tr:nth-child(even){{background:#fafbfd}}
@media print{{.no-print{{display:none}} body{{margin:10mm}}}}
.bar{{margin:10px 0}}
button{{padding:8px 14px;border:1px solid #999;border-radius:8px;background:#fff;cursor:pointer}}
</style></head><body>
<div class="no-print bar"><button onclick="window.print()">حفظ كـ PDF / طباعة</button></div>
<h1>تقرير توفر الخدمة (SLA) — نبض</h1>
<div class=mut>المدة: {esc(rng)} · تم الإنشاء: {esc(now)} · الفترة: {esc(datetime.fromtimestamp(rep.get('since',0)).strftime('%Y-%m-%d %H:%M'))} → {esc(datetime.fromtimestamp(rep.get('until',0)).strftime('%Y-%m-%d %H:%M'))}</div>
<div class=cards>
  <div class=card>الأجهزة<b>{esc(s.get('devices',0))}</b></div>
  <div class=card>المراقَبة<b>{esc(s.get('monitored',0))}</b></div>
  <div class=card>متوسط التوفر<b>{pct(s.get('pct'))}</b></div>
  <div class=card>الانقطاعات<b>{esc(s.get('outages',0))}</b></div>
  <div class=card>زمن التوقف الكلي<b>{sec(s.get('downtime'))}</b></div>
  <div class=card>MTTR<b>{sec(s.get('mttr'))}</b></div>
  <div class=card>MTBF (متوسط)<b>{sec(s.get('mtbf'))}</b></div>
</div>
<h2 style="font-size:15px;margin:18px 0 6px">أكثر الأجهزة سقوطاً</h2>
<table><thead><tr><th>الجهاز</th><th>المجموعة</th><th>انقطاعات</th><th>زمن التوقف</th><th>MTTR</th><th>التوفر</th></tr></thead>
<tbody>{"".join(top_tr) or '<tr><td colspan=6>لا توجد بيانات</td></tr>'}</tbody></table>
<h2 style="font-size:15px;margin:18px 0 6px">تفاصيل الأجهزة</h2>
<table><thead><tr><th>الجهاز</th><th>IP</th><th>المجموعة</th><th>التوفر</th><th>RTT</th><th>انقطاعات</th><th>التوقف</th><th>MTTR</th><th>MTBF</th><th>عينات</th></tr></thead>
<tbody>{"".join(tr) or '<tr><td colspan=10>لا توجد بيانات</td></tr>'}</tbody></table>
</body></html>"""
        return Response(html, mimetype="text/html; charset=utf-8",
                        headers={"Content-Disposition": f'inline; filename="nabd-sla-{rng}.html"'})

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["الجهاز", "IP", "المجموعة", "التوفر %", "متوسط التأخير ms",
                "انقطاعات", "زمن التوقف (ثانية)", "MTTR (ثانية)", "MTBF (ثانية)", "CPU %",
                "الذاكرة %", "ذروة الدخول bps", "ذروة الخروج bps", "صيانة (ثانية)",
                "العينات"])
    for d in rep["devices"]:
        w.writerow([d["name"], d["ip"], d["group"], d["pct"], d["avg_rtt"],
                    d["outages"], d["downtime"], d["mttr"], d.get("mtbf"), d["avg_cpu"],
                    d["avg_mem"], d["peak_in"], d["peak_out"],
                    d.get("maintenance", 0), d["samples"]])
    return Response("\ufeff" + buf.getvalue(),
                    mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition":
                             f'attachment; filename="nabd-sla-{rng}.csv"'})


EVENT_LABELS = {
    "down": "سقوط جهاز", "up": "عودة جهاز", "unreachable": "تعذر الوصول",
    "new_device": "جهاز جديد", "ip_change": "تغيّر عنوان IP",
    "port_down": "سقوط منفذ", "high_cpu": "ارتفاع CPU المعالج",
    "high_mem": "ارتفاع الذاكرة", "high_rtt": "ارتفاع التأخير", "sfp_low": "ضعف SFP",
    "custom_sensor": "مستشعر مخصص", "maintenance_on": "بدء صيانة",
    "maintenance_off": "انتهاء صيانة", "reboot": "إعادة تشغيل",
    "new_client": "جهاز غير معروف على الواي فاي",
}


def event_filters():
    q = str(request.args.get("q") or "").strip()[:120]
    etype = str(request.args.get("type") or "").strip()[:40]
    name = str(request.args.get("name") or "").strip()[:120]
    rng = str(request.args.get("range") or "24h").strip()
    if rng not in SAMPLE_RANGES and rng != "all":
        rng = "24h"
    limit = request.args.get("limit", 200, type=int)
    if limit is None:
        limit = 200
    limit = max(1, min(2000, limit))
    clauses, args = [], []
    if rng != "all":
        clauses.append("ts>=?")
        args.append(time.time() - SAMPLE_RANGES[rng])
    if q:
        # LOWER لأن LIKE حساس لحالة الأحرف في PostgreSQL، والأنواع مخزنة بالإنجليزية
        like = "%" + q.lower() + "%"
        matched = [code for code, label in EVENT_LABELS.items() if q.lower() in label.lower()]
        parts = ["LOWER(name) LIKE ?", "LOWER(ip) LIKE ?", "LOWER(etype) LIKE ?"]
        args.extend([like] * 3)
        if matched:
            parts.append("etype IN (" + ",".join("?" * len(matched)) + ")")
            args.extend(matched)
        clauses.append("(" + " OR ".join(parts) + ")")
    if etype:
        clauses.append("etype=?")
        args.append(etype)
    if name:
        clauses.append("name=?")
        args.append(name)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return where, args, limit, {"q": q, "type": etype, "name": name,
                                "range": rng, "limit": limit}


@app.route("/api/events")
def api_events():
    where, args, limit, meta = event_filters()
    try:
        rows = db_exec("SELECT ts,name,ip,etype FROM events" + where +
                       " ORDER BY ts DESC LIMIT ?", tuple(args) + (limit,))
        counts = db_exec("SELECT etype, COUNT(*) FROM events" + where +
                         " GROUP BY etype ORDER BY COUNT(*) DESC", tuple(args))
    except Exception as e:
        log(f"تعذر جلب السجل: {e}")
        return jsonify({"ok": False, "error": "تعذر جلب السجل"}), 500
    return jsonify({
        "ok": True, "now": time.time(), "filters": meta,
        "events": [{"ts": r[0], "name": r[1], "ip": r[2], "type": r[3]} for r in rows],
        "total": sum(c[1] for c in counts),
        "types": [{"type": c[0], "count": c[1]} for c in counts],
    })


@app.route("/api/audit")
def api_audit():
    """سجل التدقيق: من غيّر ماذا ومتى (للمدير فقط)."""
    if g.role != auth.ADMIN:
        return jsonify({"ok": False, "error": "سجل التدقيق للمدير فقط"}), 403
    rng = str(request.args.get("range") or "7d").strip()
    q = str(request.args.get("q") or "").strip()[:120]
    limit = max(1, min(1000, request.args.get("limit", 300, type=int) or 300))
    clauses, args = [], []
    if rng != "all" and rng in SAMPLE_RANGES:
        clauses.append("ts>=?")
        args.append(time.time() - SAMPLE_RANGES[rng])
    if q:
        clauses.append("(action LIKE ? OR target LIKE ? OR details LIKE ? OR ip LIKE ? OR role LIKE ?)")
        args.extend(["%" + q + "%"] * 5)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    try:
        rows = db_exec("SELECT ts, role, ip, action, target, details FROM audit_log" +
                       where + " ORDER BY ts DESC LIMIT ?", tuple(args) + (limit,))
        total = db_exec("SELECT COUNT(*) FROM audit_log" + where, tuple(args))
    except Exception as e:
        log(f"تعذر جلب سجل التدقيق: {e}")
        return jsonify({"ok": False, "error": "تعذر جلب سجل التدقيق"}), 500
    return jsonify({
        "ok": True, "now": time.time(), "range": rng, "q": q,
        "total": int((total[0][0] if total else 0) or 0),
        "entries": [{"ts": r[0], "role": r[1] or "", "ip": r[2] or "",
                     "action": r[3] or "", "target": r[4] or "",
                     "details": r[5] or ""} for r in rows],
    })


@app.route("/api/tokens", methods=["GET", "POST"])
def api_tokens():
    """رموز API للتكاملات بدل مشاركة كلمة مرور اللوحة (للمدير فقط)."""
    if request.method == "GET":
        try:
            rows = db_exec("SELECT name, role, created_at, last_used, expires "
                           "FROM api_tokens ORDER BY created_at DESC")
        except Exception as e:
            return jsonify({"ok": False, "error": f"تعذر جلب الرموز: {e}"}), 500
        return jsonify({"ok": True, "now": time.time(),
                        "tokens": [{"name": r[0], "role": r[1], "created_at": r[2],
                                    "last_used": r[3], "expires": r[4]} for r in rows]})
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()[:64]
    role = str(data.get("role") or auth.VIEWER).strip().lower()
    days = _as_int(data.get("days", 90), 90, 0)
    if not name:
        return jsonify({"ok": False, "error": "اسم الرمز مطلوب"}), 400
    if role not in (auth.ADMIN, auth.OPERATOR, auth.VIEWER):
        return jsonify({"ok": False, "error": "دور غير صالح (admin/operator/viewer)"}), 400
    if db_exec("SELECT name FROM api_tokens WHERE name=?", (name,)):
        return jsonify({"ok": False, "error": "اسم الرمز مستخدم مسبقاً"}), 409
    token = "nabd_" + secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()
    expires = time.time() + days * 86400 if days else None
    db_exec("INSERT INTO api_tokens(token_hash,name,role,created_at,last_used,expires) "
            "VALUES (?,?,?,?,?,?)", (digest, name, role, time.time(), None, expires))
    return jsonify({"ok": True, "name": name, "role": role, "expires": expires,
                    "token": token,
                    "note": "انسخ الرمز الآن — لن يظهر مرة أخرى"})


@app.route("/api/tokens/<name>", methods=["DELETE"])
def api_token_delete(name):
    guard = _write_guard()
    if guard:
        return guard
    deleted = db_exec("DELETE FROM api_tokens WHERE name=?", (name,))
    TOKEN_ROLES.clear()
    return jsonify({"ok": True, "deleted": deleted})


@app.route("/api/mfa/status")
def api_mfa_status():
    return jsonify({"ok": True, "enabled": bool(MFA_SECRET),
                    "pending": bool(MFA_PENDING.get("secret"))})


@app.route("/api/mfa/enroll", methods=["POST"])
def api_mfa_enroll():
    guard = _write_guard()
    if guard:
        return guard
    if MFA_SECRET:
        return jsonify({"ok": False, "error": "التحقق بخطوتين مفعّل مسبقاً — أوقفه أولاً"}), 409
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    MFA_PENDING.clear()
    MFA_PENDING.update({"secret": secret, "at": time.time()})
    otpauth = ("otpauth://totp/" + quote("Nabd:admin") + "?secret=" + secret +
               "&issuer=Nabd&digits=6&period=30")
    return jsonify({"ok": True, "secret": secret, "otpauth": otpauth,
                    "note": "أضف المفتاح إلى تطبيق المصادقة ثم أدخل الرمز للتأكيد"})


@app.route("/api/mfa/verify", methods=["POST"])
def api_mfa_verify():
    guard = _write_guard()
    if guard:
        return guard
    pending = MFA_PENDING.get("secret")
    if not pending:
        return jsonify({"ok": False, "error": "لا يوجد تفعيل قيد الانتظار"}), 400
    if time.time() - MFA_PENDING.get("at", 0) > 600:
        MFA_PENDING.clear()
        return jsonify({"ok": False, "error": "انتهت صلاحية التفعيل — أعد المحاولة"}), 400
    data = request.get_json(silent=True) or {}
    if not totp_verify(pending, data.get("code")):
        return jsonify({"ok": False, "error": "رمز التحقق خاطئ"}), 401
    with CFG_LOCK:
        cfg = _normalize_config(CFG)
        cfg["dashboard"]["mfa_secret"] = pending
    save_config_file(cfg)
    apply_runtime_config(cfg)
    MFA_PENDING.clear()
    return jsonify({"ok": True, "enabled": True})


@app.route("/api/mfa/disable", methods=["POST"])
def api_mfa_disable():
    guard = _write_guard()
    if guard:
        return guard
    if not MFA_SECRET:
        return jsonify({"ok": True, "enabled": False})
    data = request.get_json(silent=True) or {}
    if not totp_verify(MFA_SECRET, data.get("code")):
        return jsonify({"ok": False, "error": "رمز التحقق خاطئ"}), 401
    with CFG_LOCK:
        cfg = _normalize_config(CFG)
        cfg["dashboard"]["mfa_secret"] = ""
    save_config_file(cfg)
    apply_runtime_config(cfg)
    return jsonify({"ok": True, "enabled": False})


@app.route("/api/events/export")
def api_events_export():
    where, args, _, meta = event_filters()
    try:
        rows = db_exec("SELECT ts,name,ip,etype FROM events" + where +
                       " ORDER BY ts DESC LIMIT 20000", tuple(args))
    except Exception as e:
        log(f"تعذر تصدير السجل: {e}")
        return jsonify({"ok": False, "error": "تعذر تصدير السجل"}), 500
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["الوقت", "الجهاز", "IP", "الحدث"])
    for ts, name, ip, etype in rows:
        w.writerow([datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                    name, ip, etype])
    return Response("\ufeff" + buf.getvalue(),
                    mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="nabd-events.csv"'})


@app.route("/api/incidents")
def api_incidents():
    state_f = request.args.get("state", "all")
    kind = request.args.get("kind", "")
    q = str(request.args.get("q") or "").strip().lower()[:120]
    days = max(1, min(365, request.args.get("days", 7, type=int) or 7))
    clauses, args = ["(ended IS NULL OR started>=?)"], [time.time() - days * 86400]
    if state_f == "open":
        clauses.append("ended IS NULL")
    elif state_f == "closed":
        clauses.append("ended IS NOT NULL")
    if kind in ("device", "port", "reboot"):
        clauses.append("kind=?")
        args.append(kind)
    if q:
        clauses.append("(LOWER(name) LIKE ? OR LOWER(ip) LIKE ? OR LOWER(cause) LIKE ? "
                       "OR LOWER(item) LIKE ?)")
        args.extend(["%" + q + "%"] * 4)
    try:
        rows = db_exec("SELECT uid,name,ip,kind,item,started,ended,cause,details FROM incidents "
                       "WHERE " + " AND ".join(clauses) +
                       " ORDER BY started DESC LIMIT 300", tuple(args))
    except Exception as e:
        log(f"تعذر جلب الانقطاعات: {e}")
        return jsonify({"ok": False, "error": "تعذر جلب الانقطاعات"}), 500
    try:
        feedback = {r[0]: {"verdict": r[1], "at": r[2]} for r in
                    db_exec("SELECT uid, verdict, at FROM diagnosis_feedback")}
    except Exception:
        feedback = {}
    now = time.time()
    items = [{"id": r[0], "name": r[1], "ip": r[2], "kind": r[3], "item": r[4],
              "started": r[5], "ended": r[6], "cause": r[7],
              "duration": max(0, (r[6] or now) - r[5]),
              "details": json.loads(r[8] or "{}"),
              "feedback": feedback.get(r[0])} for r in rows]
    return jsonify({"ok": True, "now": now, "incidents": items,
                    "open": sum(1 for x in items if x["ended"] is None)})


@app.route("/api/incidents/<uid>/feedback", methods=["POST"])
def api_incident_feedback(uid):
    """تقييم المستخدم لصحة التشخيص: صحيح/غير صحيح/غير متأكد."""
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    verdict = str(data.get("verdict") or "").strip().lower()
    if verdict not in ("correct", "wrong", "unsure"):
        return jsonify({"ok": False, "error": "تقييم غير صالح (correct/wrong/unsure)"}), 400
    try:
        rows = db_exec("SELECT name FROM incidents WHERE uid=?", (str(uid)[:64],))
    except Exception:
        rows = []
    if not rows:
        return jsonify({"ok": False, "error": "لم أجد الانقطاع"}), 404
    name = rows[0][0] or ""
    now = time.time()
    db_exec("INSERT OR REPLACE INTO diagnosis_feedback(uid,name,verdict,at) VALUES (?,?,?,?)",
            (str(uid)[:64], name, verdict, now))
    log(f"تقييم التشخيص لجهاز {name}: {verdict}")
    return jsonify({"ok": True, "uid": uid, "verdict": verdict, "at": now})


INFRA_TYPES = {"switch": ("switch",), "ap": ("wifi", "ap", "ubiquiti"),
               "router": ("router", "mikrotik", "routeros")}


@app.route("/api/incidents/summary")
def api_incidents_summary():
    """بدايات انقطاع الأجهزة خلال آخر 7 أيام لرسوم الصفحة الرئيسية."""
    since = time.time() - 7 * 86400
    try:
        rows = db_exec("SELECT name,started FROM incidents WHERE kind='device' AND started>=? "
                       "ORDER BY started DESC LIMIT 5000", (since,))
    except Exception as e:
        log(f"تعذر تلخيص الانقطاعات: {e}")
        return jsonify({"ok": False, "error": "تعذر تلخيص الانقطاعات"}), 500
    return jsonify({"ok": True, "now": time.time(),
                    "starts": [{"name": r[0], "at": r[1]} for r in rows]})


@app.route("/api/infra")
def api_infra():
    """السويتشات ونقاط الوصول والراوترات مع منافذها وعملائها."""
    with LOCK:
        devs = {n: dict(d) for n, d in DEVS.items()}
    with SNMP_LOCK:
        states = {n: copy.deepcopy(s) for n, s in SNMP_STATE.items()}
    out = []
    for name, d in devs.items():
        kind = (d.get("kind") or "").lower()
        kind_type = next((t for t, kinds in INFRA_TYPES.items() if kind in kinds), None)
        if not kind_type:
            continue
        st = states.get(name) or {}
        clients = [w for w in (st.get("wifi") or []) if w.get("kind") == "client"]
        signals = [w["signal"] for w in clients if isinstance(w.get("signal"), (int, float))]
        children = [c for c in devs.values() if c["parent"] == name]
        out.append({
            "name": name, "ip": d["ip"], "type": kind_type, "group": d["group"],
            "eff": d["eff"], "rtt": d["rtt"], "since": d["since"],
            "snmp_ok": bool(st.get("ok")), "snmp_error": st.get("error") or "",
            "snmp_at": st.get("at"),
            "cpu": st.get("cpu"), "mem": (st.get("mem") or {}).get("pct"),
            "temp": st.get("temp"),
            "uptime": (st.get("sys") or {}).get("uptime_seconds"),
            "traffic": st.get("total") or {},
            "ports": [{"name": r.get("name"), "alias": r.get("alias") or "",
                       "up": r.get("oper") == 1, "disabled": r.get("admin") == 2,
                       "speed": r.get("speed"),
                       "errors": (r.get("in_errors") or 0) + (r.get("out_errors") or 0),
                       "devices": [c["name"] for c in children if c.get("parent_port") and
                                   c["parent_port"].lower() == str(r.get("name")).lower()]}
                      for r in (st.get("interfaces") or [])],
            "clients": [{"name": w.get("name") or w.get("mac") or "—", "mac": w.get("mac"),
                         "signal": w.get("signal"), "ssid": w.get("ssid")} for w in clients],
            "weak_clients": sum(1 for v in signals if v < -75),
            "avg_signal": round(sum(signals) / len(signals)) if signals else None,
            "children": [{"name": c["name"], "eff": c["eff"]} for c in children],
        })
    order = {"down": 0, "unreachable": 1, "unknown": 2, "up": 3}
    out.sort(key=lambda x: (order.get(x["eff"], 9), x["name"]))
    return jsonify({"ok": True, "now": time.time(), "snmp_enabled": bool(SNMP_ON),
                    "devices": out})


AP_KINDS = {"wifi", "ap", "ubiquiti", "ubnt", "wireless"}


@app.route("/api/clients")
def api_clients():
    """كل نقطة وصول ومن يتصل بها: لاسلكياً عبر SNMP، وسلكياً من تبعية الأجهزة."""
    now = time.time()
    with LOCK:
        devs = {n: dict(d) for n, d in DEVS.items()}
    with SNMP_LOCK:
        states = {n: {k: s.get(k) for k in ("ok", "at", "error", "vendor")}
                  for n, s in SNMP_STATE.items()}
    try:
        rows = db_exec("SELECT ap,mac,ip,name,first_seen,since,last_seen,missed,details "
                       "FROM wifi_clients")
        labels = mac_labels()
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500
    directory = mac_directory()
    by_ip = {d["ip"]: d for d in devs.values()}
    interval = _as_int(SNMP.get("poll_seconds", 60), 60, 10)
    aps = {n for n, d in devs.items() if (d.get("kind") or "").lower() in AP_KINDS}
    aps |= {r[0] for r in rows if r[0] in devs}

    def readable(ap):
        st = states.get(ap) or {}
        return (devs[ap]["eff"] == "up" and bool(st.get("ok"))
                and now - (st.get("at") or 0) <= interval * 3 + 30)

    live = {mac for ap, mac, *_r, missed, _d in rows
            if ap in devs and missed < LEFT_AFTER and readable(ap)}
    clients = {ap: [] for ap in aps}
    for ap, mac, ip, label, first, since, last, missed, details in rows:
        if ap not in aps:
            continue
        here = readable(ap) and missed < LEFT_AFTER
        if not here and mac in live:
            continue            # انتقل إلى نقطة أخرى ويظهر هناك
        try:
            info = json.loads(details or "{}")
        except ValueError:
            info = {}
        known = directory.get(mac) or {}
        ip = ip or known.get("ip") or ""
        monitored = by_ip.get(ip)
        signal = info.get("signal")
        if not readable(ap):
            status = "unknown"
        elif missed >= LEFT_AFTER:
            status = "left"
        elif isinstance(signal, (int, float)) and signal < -75:
            status = "weak"
        else:
            status = "connected"
        try:
            random_mac = bool(int(mac[:2], 16) & 2)
        except ValueError:
            random_mac = False
        label_set, is_known = labels.get(mac, ("", False))
        clients[ap].append({
            **info, "mac": mac, "ip": ip, "link": "wireless", "status": status,
            "name": label_set or (monitored or {}).get("name") or known.get("name") or label or "",
            "label": label_set, "known": is_known or bool(monitored),
            "device": (monitored or {}).get("name") or "",
            "ping": (monitored or {}).get("eff") or "",
            "random_mac": random_mac,
            "first_seen": first, "since": since, "last_seen": last,
        })
    # أجهزة مراقَبة تتبع النقطة ولم تظهر ضمن المتصلين لاسلكياً (سلكية عادة)
    for ap in aps:
        listed = {c["device"] for c in clients[ap]}
        for d in devs.values():
            if d["parent"] != ap or d["name"] in listed:
                continue
            clients[ap].append({
                "name": d["name"], "device": d["name"], "ip": d["ip"], "mac": "",
                "link": "child", "known": True, "ping": d["eff"], "since": d["since"], "rtt": d["rtt"],
                "status": {"up": "connected", "down": "left"}.get(d["eff"], "unknown"),
                "port": d.get("parent_port") or "",
            })
    order = {"weak": 0, "connected": 1, "unknown": 2, "left": 3}
    out = []
    for ap in sorted(aps, key=lambda n: (devs[n]["eff"] == "up", n)):
        d, st = devs[ap], states.get(ap) or {}
        items = sorted(clients[ap], key=lambda c: (order[c["status"]], c["name"] or c["mac"]))
        wireless = any(c["link"] == "wireless" for c in items)
        note = ""
        if not SNMP_ON:
            note = "SNMP متوقف. فعّله من الإعدادات لقراءة المتصلين."
        elif d["eff"] != "up":
            note = "النقطة لا تستجيب، فلا يمكن التحقق من المتصلين بها. المعروض آخر ما قُرئ."
        elif not st.get("at"):
            note = "بانتظار أول قراءة SNMP."
        elif not st.get("ok"):
            note = "تعذرت قراءة SNMP: " + (st.get("error") or "لا استجابة")
        elif not wireless:
            note = ("لم تُرجع النقطة أي عميل لاسلكي. القراءة مدعومة على MikroTik (حزمة wireless) "
                    "و Ubiquiti airMAX. نقاط Ruijie (RAP) لا تُعرّض جدول المحطات عبر SNMP — "
                    "المتصلون يظهرون عبر السويتش/الكونترولر في أقسامها.")
        out.append({"name": ap, "ip": d["ip"], "eff": d["eff"], "read_at": st.get("at"),
                    "note": note, "clients": items})
    return jsonify({"ok": True, "now": now, "aps": out})


@app.route("/api/clients/label", methods=["POST"])
def api_clients_label():
    """تسمية جهاز أو تعليمه معروفاً. بلا mac مع all=true: كل المتصلين معروفون."""
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "بيانات غير صالحة"}), 400
    try:
        with WIFI_LOCK:
            if data.get("all") is True:
                db_exec("UPDATE known_macs SET known=1")
                return jsonify({"ok": True})
            mac = norm_mac(data.get("mac"))
            if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                return jsonify({"ok": False, "error": "عنوان MAC غير صالح"}), 400
            label = " ".join(str(data.get("label") or "").split())[:64]
            known = 1 if (data.get("known") or label) else 0
            if db_exec("SELECT mac FROM known_macs WHERE mac=?", (mac,)):
                db_exec("UPDATE known_macs SET label=?, known=? WHERE mac=?", (label, known, mac))
            else:
                db_exec("INSERT INTO known_macs(mac,label,known,first_seen) VALUES (?,?,?,?)",
                        (mac, label, known, time.time()))
    except Exception as e:
        log(f"تعذر حفظ اسم الجهاز: {e}")
        return jsonify({"ok": False, "error": "تعذر الحفظ"}), 500
    return jsonify({"ok": True})


@app.route("/api/alerts")
def api_alerts():
    return jsonify(active_alerts())


@app.route("/api/stream")
def api_stream():
    """SSE: يُخطر اللوحة فور تغيّر الحالة بدل انتظار الـ polling."""
    def events():
        global STATUS_REV
        last_seen = -1
        yield "retry: 3000\n\n"
        while True:
            with STATUS_COND:
                if last_seen >= 0 and STATUS_REV == last_seen:
                    STATUS_COND.wait(timeout=20)
                if STATUS_REV == last_seen:
                    yield ": keepalive\n\n"
                    continue
                last_seen = STATUS_REV
            yield ("event: status\ndata: " + json.dumps({"rev": last_seen,
                   "at": time.time()}, separators=(",", ":")) + "\n\n")
    return Response(stream_with_context(events()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/alerts/ack", methods=["POST"])
def api_alerts_ack():
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    key = str(data.get("key") or "").strip()
    if not key or len(key) > 200:
        return jsonify({"ok": False, "error": "مفتاح التنبيه غير صالح"}), 400
    ack = bool(data.get("ack", True))
    status = str(data.get("status") or ("acknowledged" if ack else "")).strip().lower()
    note = str(data.get("note") or "").strip()[:500]
    name = str(data.get("name") or "").strip()[:200]
    if ack and status not in ACK_STATUSES:
        return jsonify({"ok": False, "error": "حالة غير صالحة (acknowledged/in_progress/resolved)"}), 400
    ack_alert(key, ack, status=status or "acknowledged", note=note, name=name)
    bump_status()
    return jsonify({"ok": True, "key": key, "acked": ack, "status": status if ack else "", "note": note})


@app.route("/api/maintenance/schedules", methods=["GET", "POST"])
def api_maint_schedules():
    if request.method == "GET":
        try:
            rows = db_exec("SELECT id, scope, weekday, start_min, duration_min, enabled "
                           "FROM maintenance_schedule ORDER BY id")
        except Exception as e:
            return jsonify({"ok": False, "error": f"تعذر جلب الجدولة: {e}"}), 500
        return jsonify({"ok": True, "now": time.time(), "schedules": [
            {"id": r[0], "scope": r[1], "weekday": r[2], "start_min": r[3],
             "duration_min": r[4], "enabled": bool(r[5])} for r in rows]})
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    scope = str(data.get("scope") or "").strip()[:200]
    if not scope:
        return jsonify({"ok": False, "error": "اختر جهازاً أو مجموعة"}), 400
    weekday = _as_int(data.get("weekday", 0), 0, 0)
    if weekday > 6:
        return jsonify({"ok": False, "error": "يوم غير صالح (0-6)"}), 400
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", str(data.get("start") or "02:00"))
    if not m:
        return jsonify({"ok": False, "error": "وقت البداية غير صالح (HH:MM)"}), 400
    start_min = min(23, int(m.group(1))) * 60 + min(59, int(m.group(2)))
    duration = min(1440, _as_int(data.get("duration_min", 60), 60, 5))
    db_exec("INSERT INTO maintenance_schedule(scope, weekday, start_min, duration_min, enabled) "
            "VALUES (?,?,?,?,1)", (scope, weekday, start_min, duration))
    return jsonify({"ok": True, "scope": scope, "weekday": weekday,
                    "start_min": start_min, "duration_min": duration})


@app.route("/api/maintenance/schedules/<int:sid>", methods=["DELETE"])
def api_maint_schedule_delete(sid):
    guard = _write_guard()
    if guard:
        return guard
    db_exec("DELETE FROM maintenance_schedule WHERE id=?", (sid,))
    MAINT_SCHED_DONE.pop(sid, None)
    return jsonify({"ok": True})


@app.route("/api/devices/<name>/maintenance", methods=["POST"])
def api_device_maintenance(name):
    guard = _write_guard()
    if guard:
        return guard
    with LOCK:
        if name not in DEVS:
            return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
    data = request.get_json(silent=True) or {}
    minutes = _as_int(data.get("minutes", 0), 0, 0)
    until = set_maintenance(name, minutes)
    log_event(time.time(), name,
              (DEVS.get(name) or {}).get("ip", "-"),
              "maintenance_on" if minutes else "maintenance_off")
    log(f"وضع الصيانة لجهاز {name}: " +
        ("مفعّل " + str(minutes) + " دقيقة" if minutes else "متوقف"))
    bump_status()
    return jsonify({"ok": True, "name": name, "until": until,
                    "active": until > time.time()})


def alert_counts():
    try:
        data = active_alerts()
        counts = dict(data.get("counts") or {})
        counts["maint"] = len(data.get("maintenance") or [])
        return counts
    except Exception:
        return {"total": 0, "critical": 0, "warning": 0, "unacked": 0, "maint": 0}


def _write_guard():
    if request.method in ("POST", "PUT") and not request.is_json:
        return jsonify({"ok": False, "error": "أرسل البيانات بصيغة JSON"}), 415
    origin = request.headers.get("Origin")
    if origin and urlparse(origin).netloc != request.host:
        return jsonify({"ok": False, "error": "طلب غير مسموح"}), 403
    # حماية CSRF إضافية: المتصفحات الحديثة ترسل Sec-Fetch-Site
    site = request.headers.get("Sec-Fetch-Site")
    if not origin and site and site not in ("same-origin", "none"):
        return jsonify({"ok": False, "error": "طلب غير مسموح"}), 403
    return None


@app.after_request
def _audit_write(resp):
    """يسجل كل عملية كتابة ناجحة على API في سجل التدقيق تلقائياً."""
    try:
        if (request.method in ("POST", "PUT", "DELETE")
                and 200 <= resp.status_code < 300
                and request.path.startswith("/api/")):
            parts = [p for p in request.path.split("/") if p]
            target = "/".join(parts[2:])[:200] if len(parts) > 2 else ""
            details = ""
            try:
                body = resp.get_json(silent=True)
            except Exception:
                body = None
            if isinstance(body, dict):
                for key in ("device", "name", "key", "message"):
                    if key not in body:
                        continue
                    val = body[key]
                    if isinstance(val, dict):
                        val = val.get("name") or val.get("ip") or ""
                    details = str(val)[:300]
                    break
            db_exec("INSERT INTO audit_log(ts,role,ip,action,target,details) "
                    "VALUES (?,?,?,?,?,?)",
                    (time.time(), str(getattr(g, "role", "") or ""),
                     request.remote_addr or "-",
                     (request.method + " " + request.path)[:120], target, details))
    except Exception as e:
        try:
            log(f"تعذر تسجيل التدقيق: {e}")
        except Exception:
            pass
    return resp


@app.route("/api/devices", methods=["POST"])
def api_add_device():
    guard = _write_guard()
    if guard:
        return guard
    try:
        row = add_device(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        log(f"خطأ في إضافة جهاز: {e}")
        return jsonify({"ok": False, "error": "تعذر حفظ الجهاز"}), 500
    log(f"أُضيف جهاز من اللوحة: {row['name']} ({row['ip']})")
    bump_status()
    return jsonify({"ok": True, "device": row})


@app.route("/api/devices/<name>", methods=["PUT", "DELETE"])
def api_change_device(name):
    guard = _write_guard()
    if guard:
        return guard
    try:
        if request.method == "DELETE":
            delete_device(name)
            log(f"حُذف جهاز من اللوحة: {name}")
            bump_status()
            return jsonify({"ok": True})
        row = update_device(name, request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        log(f"خطأ في تعديل جهاز: {e}")
        return jsonify({"ok": False, "error": "تعذر حفظ التعديل"}), 500
    row = {k: v for k, v in row.items() if k != "snmp_community"}
    log(f"عُدّل جهاز من اللوحة: {name} → {row['name']} ({row['ip']})")
    bump_status()
    return jsonify({"ok": True, "device": row})


@app.route("/api/settings", methods=["GET", "PUT"])
def api_settings():
    if request.method == "GET":
        with CFG_LOCK:
            cfg = _normalize_config(CFG)
        dr = cfg["discover"]["router"]
        return jsonify({
            "monitor": {
                "check_interval": INTERVAL,
                "fail_threshold": THRESH,
                "workers": WORKERS,
                "check_timeout_seconds": PROBE_TIMEOUT,
                "events_retention_days": EVENTS_KEEP_DAYS,
                "heartbeat_hour": HB_HOUR,
            },
            "notifications": {k: notif_on(k) for k in NOTIF_KEYS},
            "telegram": {
                "has_token": TOKEN_OK,
                "token_from_env": bool(os.environ.get("NABD_TELEGRAM_TOKEN", "").strip()),
                "chat_ids": list(CHATS),
                "enabled": TG_ON,
            },
            "scan": {
                "subnets": cfg["scan"]["subnets"],
                "auto_minutes": cfg["scan"]["auto_minutes"],
                "effective_subnets": _effective_subnets(),
            },
            "discover": {
                "host": dr["host"],
                "user": dr["user"],
                "has_password": bool(dr["password"]) and not str(dr["password"]).startswith("PUT_"),
                "port": dr["port"],
                "auto_minutes": cfg["discover"]["auto_minutes"],
                "enabled": DISC_ON,
            },
            "dashboard": {
                "host": DASH_HOST,
                "port": DASH_PORT,
                "has_password": bool(DASH_PW),
                "has_viewer_password": bool(VIEWER_PW),
                "has_operator_password": bool(OPERATOR_PW),
                "mfa_enabled": bool(MFA_SECRET),
                "password_from_env": bool(os.environ.get("NABD_DASH_PASSWORD", "")),
                "live_seconds": LIVE_SECONDS,
                "auth_max_fails": AUTH_MAX_FAILS,
                "auth_block_seconds": AUTH_BLOCK_SECONDS,
            },
            "snmp": {
                "enabled": bool(cfg["snmp"]["enabled"]),
                "has_community": bool(cfg["snmp"]["community"]),
                "port": cfg["snmp"]["port"],
                "timeout": cfg["snmp"]["timeout"],
                "retries": cfg["snmp"]["retries"],
                "poll_seconds": cfg["snmp"]["poll_seconds"],
                "cpu_warn": cfg["snmp"]["cpu_warn"],
                "mem_warn": cfg["snmp"]["mem_warn"],
                "rtt_warn": cfg["snmp"]["rtt_warn"],
                "sfp_rx_min": cfg["snmp"]["sfp_rx_min"],
                "history_points": cfg["snmp"]["history_points"],
                "alert_cooldown_minutes": cfg["snmp"]["alert_cooldown_minutes"],
                "poll": dict(SNMP_POLL_STATE),
            },
            "metrics": {
                "enabled": bool(cfg["metrics"]["enabled"]),
                "sample_seconds": cfg["metrics"]["sample_seconds"],
                "keep_days": cfg["metrics"]["keep_days"],
                "rollup_enabled": cfg["metrics"]["rollup_enabled"],
                "rollup_keep_days": cfg["metrics"]["rollup_keep_days"],
            },
            "webhook": {
                "enabled": bool(cfg["webhook"]["enabled"]),
                "url": cfg["webhook"]["url"],
                "slack_url": cfg["webhook"].get("slack_url") or "",
                "teams_url": cfg["webhook"].get("teams_url") or "",
                "has_secret": bool(cfg["webhook"]["secret"]),
                "kinds": list(cfg["webhook"]["kinds"]),
                "ready": webhook_ready(),
            },
            "email": {
                "enabled": bool(cfg["email"]["enabled"]),
                "host": cfg["email"]["host"],
                "port": cfg["email"]["port"],
                "user": cfg["email"]["user"],
                "has_password": bool(cfg["email"]["password"]),
                "password_from_env": bool(os.environ.get("NABD_SMTP_PASSWORD", "")),
                "from": cfg["email"]["from"],
                "to": list(cfg["email"]["to"]),
                "tls": bool(cfg["email"]["tls"]),
                "ssl": bool(cfg["email"]["ssl"]),
            },
            "version": VERSION,
        })

    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    with CFG_LOCK:
        cfg = _normalize_config(CFG)
    old_host, old_port = DASH_HOST, DASH_PORT
    old_pw = (DASH_PW, VIEWER_PW, OPERATOR_PW)

    mon = data.get("monitor") or {}
    cfg["check_interval"] = _as_int(mon.get("check_interval", INTERVAL), INTERVAL, 2)
    cfg["fail_threshold"] = _as_int(mon.get("fail_threshold", THRESH), THRESH, 1)
    cfg["workers"] = min(512, _as_int(mon.get("workers", WORKERS), WORKERS, 1))
    cfg["check_timeout_seconds"] = _as_range(
        mon.get("check_timeout_seconds", PROBE_TIMEOUT), PROBE_TIMEOUT, 0.5, 30)
    cfg["events_retention_days"] = _as_int(
        mon.get("events_retention_days", EVENTS_KEEP_DAYS), EVENTS_KEEP_DAYS, 1)
    cfg["heartbeat_hour"] = _norm_hour(mon.get("heartbeat_hour", HB_HOUR))

    nots = data.get("notifications") or {}
    for key in NOTIF_KEYS:
        if key in nots:
            cfg["notifications"][key] = bool(nots[key])

    tg = data.get("telegram") or {}
    token = str(tg.get("token") or "").strip()
    if token and not token.startswith("PUT_"):
        cfg["telegram"]["token"] = token
    if tg.get("clear_token"):
        cfg["telegram"]["token"] = ""
    if "chat_ids" in tg:
        raw_chats = tg.get("chat_ids") or []
        if isinstance(raw_chats, str):
            raw_chats = re.split(r"[,،\s]+", raw_chats)
        cfg["telegram"]["chat_ids"] = [
            str(c).strip() for c in raw_chats
            if str(c).strip() and not str(c).strip().startswith("PUT_")
        ]

    scan_in = data.get("scan") or {}
    if "subnets" in scan_in:
        raw = scan_in.get("subnets") or []
        if isinstance(raw, str):
            raw = re.split(r"[,،\s]+", raw)
        subnets, bad = [], []
        for item in raw:
            prefix = subnet_prefix(item)
            if not prefix:
                continue
            if _valid_subnet(prefix):
                if prefix not in subnets:
                    subnets.append(prefix)
            else:
                bad.append(str(item))
        if bad:
            return jsonify({"ok": False, "error": "شبكة غير صالحة: " + "، ".join(bad)}), 400
        cfg["scan"]["subnets"] = subnets
    if "auto_minutes" in scan_in:
        cfg["scan"]["auto_minutes"] = _as_float(scan_in.get("auto_minutes", 0), 0, 0)

    disc_in = data.get("discover") or {}
    dr = cfg["discover"]["router"]
    if "host" in disc_in:
        host = str(disc_in.get("host") or "").strip()
        if host and not valid_ip(host):
            return jsonify({"ok": False, "error": "عنوان الراوتر غير صالح"}), 400
        dr["host"] = host
    if "user" in disc_in:
        dr["user"] = str(disc_in.get("user") or "nabd").strip() or "nabd"
    if "password" in disc_in:
        password = str(disc_in.get("password") or "")
        if password:
            dr["password"] = password
    if disc_in.get("clear_password"):
        dr["password"] = ""
    if "port" in disc_in:
        dr["port"] = _as_int(disc_in.get("port", dr["port"]), dr["port"], 1)
    if "auto_minutes" in disc_in:
        cfg["discover"]["auto_minutes"] = _as_float(
            disc_in.get("auto_minutes", 0), 0, 0)

    dash_in = data.get("dashboard") or {}
    if "host" in dash_in:
        host = str(dash_in.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        if len(host) > 64:
            return jsonify({"ok": False, "error": "عنوان الاستماع طويل جداً"}), 400
        cfg["dashboard"]["host"] = host
    if "port" in dash_in:
        cfg["dashboard"]["port"] = _as_int(dash_in.get("port", DASH_PORT), DASH_PORT, 1)
    if "live_seconds" in dash_in:
        cfg["dashboard"]["live_seconds"] = _as_int(
            dash_in.get("live_seconds", LIVE_SECONDS), LIVE_SECONDS, 2)
    if "auth_max_fails" in dash_in:
        cfg["dashboard"]["auth_max_fails"] = _as_int(
            dash_in.get("auth_max_fails", AUTH_MAX_FAILS), AUTH_MAX_FAILS, 3)
    if "auth_block_seconds" in dash_in:
        cfg["dashboard"]["auth_block_seconds"] = _as_int(
            dash_in.get("auth_block_seconds", AUTH_BLOCK_SECONDS), AUTH_BLOCK_SECONDS, 30)
    password = str(dash_in.get("password") or "")
    if password:
        cfg["dashboard"]["password"] = password
    if dash_in.get("clear_password"):
        cfg["dashboard"]["password"] = ""
    viewer = str(dash_in.get("viewer_password") or "")
    if viewer:
        cfg["dashboard"]["viewer_password"] = viewer
    if dash_in.get("clear_viewer_password") or dash_in.get("clear_password"):
        cfg["dashboard"]["viewer_password"] = ""
    operator = str(dash_in.get("operator_password") or "")
    if operator:
        cfg["dashboard"]["operator_password"] = operator
    if dash_in.get("clear_operator_password") or dash_in.get("clear_password"):
        cfg["dashboard"]["operator_password"] = ""
    admin_pw = os.environ.get("NABD_DASH_PASSWORD", "") or cfg["dashboard"]["password"]
    viewer_pw = cfg["dashboard"].get("viewer_password") or ""
    operator_pw = cfg["dashboard"].get("operator_password") or ""
    if viewer and not admin_pw:
        return jsonify({"ok": False, "error": "عيّن كلمة مرور المدير قبل كلمة مرور المشاهد"}), 400
    if operator and not admin_pw:
        return jsonify({"ok": False, "error": "عيّن كلمة مرور المدير قبل كلمة مرور المشغّل"}), 400
    if viewer_pw and viewer_pw == admin_pw:
        return jsonify({"ok": False, "error": "كلمة مرور المشاهد يجب أن تختلف عن كلمة مرور المدير"}), 400
    if operator_pw and operator_pw in (admin_pw, viewer_pw):
        return jsonify({"ok": False, "error": "كلمة مرور المشغّل يجب أن تختلف عن كلمتي المدير والمشاهد"}), 400

    snmp_in = data.get("snmp") or {}
    sn = cfg["snmp"]
    if "enabled" in snmp_in:
        sn["enabled"] = bool(snmp_in["enabled"])
    if "community" in snmp_in:
        community = str(snmp_in.get("community") or "").strip()
        if community:
            if len(community) > 64:
                return jsonify({"ok": False, "error": "اسم مجتمع SNMP طويل جداً"}), 400
            sn["community"] = community
        # قيمة فارغة تعني "لا تغيّر المجتمع الحالي" حتى لا نكشفه أو نمسحه سهواً.
    if "port" in snmp_in:
        sn["port"] = _as_int(snmp_in.get("port", sn["port"]), sn["port"], 1)
    if "timeout" in snmp_in:
        sn["timeout"] = _as_range(snmp_in.get("timeout", sn["timeout"]), sn["timeout"], 0.2, 15)
    if "retries" in snmp_in:
        sn["retries"] = _as_int(snmp_in.get("retries", sn["retries"]), sn["retries"], 0)
    if "poll_seconds" in snmp_in:
        sn["poll_seconds"] = _as_int(snmp_in.get("poll_seconds", sn["poll_seconds"]), sn["poll_seconds"], 10)
    if "cpu_warn" in snmp_in:
        sn["cpu_warn"] = min(100, _as_int(snmp_in.get("cpu_warn", sn["cpu_warn"]), sn["cpu_warn"], 1))
    if "mem_warn" in snmp_in:
        sn["mem_warn"] = min(100, _as_int(snmp_in.get("mem_warn", sn["mem_warn"]), sn["mem_warn"], 1))
    if "rtt_warn" in snmp_in:
        sn["rtt_warn"] = _as_range(snmp_in.get("rtt_warn", sn["rtt_warn"]),
                                   sn["rtt_warn"], 1, 600000)
    if "sfp_rx_min" in snmp_in:
        sn["sfp_rx_min"] = _as_range(snmp_in.get("sfp_rx_min", sn["sfp_rx_min"]), sn["sfp_rx_min"], -60, 10)
    if "history_points" in snmp_in:
        sn["history_points"] = min(1440, _as_int(
            snmp_in.get("history_points", sn["history_points"]), sn["history_points"], 10))
    if "alert_cooldown_minutes" in snmp_in:
        sn["alert_cooldown_minutes"] = min(1440, _as_int(
            snmp_in.get("alert_cooldown_minutes", sn["alert_cooldown_minutes"]),
            sn["alert_cooldown_minutes"], 0))

    metrics_in = data.get("metrics") or {}
    mt = cfg["metrics"]
    if "enabled" in metrics_in:
        mt["enabled"] = bool(metrics_in["enabled"])
    if "sample_seconds" in metrics_in:
        mt["sample_seconds"] = _as_int(
            metrics_in.get("sample_seconds", mt["sample_seconds"]),
            mt["sample_seconds"], 10)
    if "keep_days" in metrics_in:
        mt["keep_days"] = min(3650, _as_int(
            metrics_in.get("keep_days", mt["keep_days"]), mt["keep_days"], 1))
    if "rollup_enabled" in metrics_in:
        mt["rollup_enabled"] = bool(metrics_in["rollup_enabled"])
    if "rollup_keep_days" in metrics_in:
        mt["rollup_keep_days"] = min(3650, _as_int(
            metrics_in.get("rollup_keep_days", mt["rollup_keep_days"]),
            mt["rollup_keep_days"], 1))
    if mt["rollup_enabled"]:
        mt["keep_days"] = min(mt["keep_days"], 7)

    email_in = data.get("email") or {}
    em = cfg["email"]
    if "enabled" in email_in:
        em["enabled"] = bool(email_in["enabled"])
    if "host" in email_in:
        em["host"] = str(email_in.get("host") or "").strip()
    if "port" in email_in:
        em["port"] = _as_int(email_in.get("port", em["port"]), em["port"], 1)
    if "user" in email_in:
        em["user"] = str(email_in.get("user") or "").strip()
    if "password" in email_in:
        password = str(email_in.get("password") or "")
        if password:
            em["password"] = password
    if email_in.get("clear_password"):
        em["password"] = ""
    if "from" in email_in:
        em["from"] = str(email_in.get("from") or "").strip()
    if "to" in email_in:
        raw_to = email_in.get("to") or []
        if isinstance(raw_to, str):
            raw_to = re.split(r"[,;\s]+", raw_to)
        em["to"] = [str(x).strip() for x in raw_to if str(x).strip()]
    if "tls" in email_in:
        em["tls"] = bool(email_in["tls"])
    if "ssl" in email_in:
        em["ssl"] = bool(email_in["ssl"])
    if em["enabled"] and (not em["host"] or not em["to"]):
        return jsonify({"ok": False,
                        "error": "لتشغيل البريد: اكتب خادم SMTP وعنوان المستلم"}), 400
    if em["enabled"] and not (em["from"] or em["user"]):
        return jsonify({"ok": False, "error": "اكتب بريد المرسل (from)"}), 400

    hook_in = data.get("webhook") or {}
    wh = cfg["webhook"]
    if "enabled" in hook_in:
        wh["enabled"] = bool(hook_in["enabled"])
    if "url" in hook_in:
        url = str(hook_in.get("url") or "").strip()
        if url and not url.startswith(("http://", "https://")):
            return jsonify({"ok": False, "error": "رابط Webhook يجب أن يبدأ بـ http:// أو https://"}), 400
        if len(url) > 2000:
            return jsonify({"ok": False, "error": "رابط Webhook طويل جداً"}), 400
        wh["url"] = url
    if "secret" in hook_in:
        secret = str(hook_in.get("secret") or "")
        if secret:
            wh["secret"] = secret
    if hook_in.get("clear_secret"):
        wh["secret"] = ""
    for channel in ("slack", "teams"):
        key = channel + "_url"
        if key in hook_in:
            curl_ = str(hook_in.get(key) or "").strip()
            if curl_ and not curl_.startswith(("http://", "https://")):
                return jsonify({"ok": False,
                                "error": f"رابط {channel} يجب أن يبدأ بـ http:// أو https://"}), 400
            if len(curl_) > 2000:
                return jsonify({"ok": False, "error": "رابط طويل جداً"}), 400
            wh[key] = curl_
    if "kinds" in hook_in:
        raw_kinds = hook_in.get("kinds") or []
        if isinstance(raw_kinds, str):
            raw_kinds = re.split(r"[,،\s]+", raw_kinds)
        wh["kinds"] = [k for k in NOTIF_KEYS if k in {str(x).strip() for x in raw_kinds}]
    if wh["enabled"] and not wh["url"]:
        return jsonify({"ok": False, "error": "لتشغيل Webhook: اكتب رابط الاستقبال"}), 400

    try:
        save_config_file(cfg)
    except Exception as e:
        log(f"تعذر حفظ الإعدادات: {e}")
        return jsonify({"ok": False, "error": "تعذر حفظ الإعدادات"}), 500
    apply_runtime_config(cfg)
    restart = (DASH_HOST != old_host or DASH_PORT != old_port)
    password_changed = bool(DASH_PW) and (DASH_PW, VIEWER_PW, OPERATOR_PW) != old_pw
    log("حُدّثت الإعدادات من اللوحة" + (" (يتطلب إعادة تشغيل لتغيير المنفذ)" if restart else ""))
    message = "حُفظت الإعدادات وطُبّقت فوراً."
    if restart:
        message = "حُفظت الإعدادات. أعد تشغيل نبض لتطبيق تغيير المنفذ/الاستماع."
    if password_changed:
        message += " سجّل الدخول من جديد."
    bump_status()
    return jsonify({
        "ok": True,
        "restart_required": restart,
        "password_changed": password_changed,
        "telegram_enabled": TG_ON,
        "message": message,
    })


@app.route("/api/telegram/test", methods=["POST"])
def api_tg_test():
    guard = _write_guard()
    if guard:
        return guard
    if not TG_ON:
        return jsonify({"ok": False, "error": "أضف توكن البوت وchat_id أولاً"}), 400
    results = []
    for chat in CHATS:
        results.append({"chat": chat,
                        "result": tg_send(chat, f"💓 نبض: رسالة تجريبية ناجحة\nالوقت: {now_str()}")})
    return jsonify({"ok": all(r["result"] == "ok" for r in results), "results": results})


@app.route("/api/webhook/test", methods=["POST"])
def api_webhook_test():
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    url = str(data.get("url") or "").strip() or None
    secret = data.get("secret") if "secret" in data else None
    if url is None and not webhook_ready():
        return jsonify({"ok": False, "error": "اكتب رابط Webhook واحفظ الإعدادات أولاً"}), 400
    result = webhook_send("💓 نبض: إشعار Webhook تجريبي ناجح\nالوقت: " + now_str(),
                          "daily_report", url=url, secret=secret)
    if result != "ok":
        return jsonify({"ok": False, "error": result}), 502
    return jsonify({"ok": True, "message": "وصل الإشعار التجريبي بنجاح"})


@app.route("/api/telegram/chats", methods=["POST"])
def api_tg_chats():
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    token = str(data.get("token") or "").strip() or TOKEN
    if not token or token.startswith("PUT_"):
        return jsonify({"ok": False, "error": "ضع توكن البوت أولاً"}), 400
    try:
        r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates", timeout=20).json()
    except Exception as e:
        return jsonify({"ok": False, "error": f"تعذر الاتصال بتيليجرام: {e}"}), 502
    if not r.get("ok"):
        return jsonify({"ok": False,
                        "error": str(r.get("description") or "رفض تيليجرام التوكن")}), 400
    seen = {}
    for update in r.get("result", []):
        m = (update.get("message") or update.get("channel_post")
             or update.get("my_chat_member") or {})
        chat = m.get("chat")
        if chat:
            seen[str(chat["id"])] = (chat.get("title") or chat.get("username")
                                     or chat.get("first_name") or "")
    chats = [{"id": cid, "title": title} for cid, title in seen.items()]
    return jsonify({"ok": True, "chats": chats})


@app.route("/api/scan/start", methods=["POST"])
def api_scan_start():
    guard = _write_guard()
    if guard:
        return guard
    try:
        start_scan_async()
    except RuntimeError as e:
        return jsonify({"ok": False, "error": str(e)}), 409
    return jsonify({"ok": True, "message": "بدأ فحص الشبكة"})


@app.route("/api/scan/status")
def api_scan_status():
    with SCAN_LOCK:
        state = {k: v for k, v in SCAN_STATE.items() if k != "results"}
        state["results"] = list(SCAN_STATE["results"])
    return jsonify(state)


@app.route("/api/scan/add", methods=["POST"])
def api_scan_add():
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    with SCAN_LOCK:
        results = list(SCAN_STATE["results"])
    if data.get("all"):
        chosen = [r for r in results if not r.get("known")]
    else:
        wanted = {str(x) for x in (data.get("ips") or [])}
        chosen = [r for r in results if r.get("ip") in wanted]
    added, skipped, changes = add_scan_candidates(chosen)
    if added:
        for x in added:
            log_event(time.time(), x["name"], x["ip"], "new_device")
        notify(f"🆕 أُضيف {len(added)} جهاز من فحص الشبكة إلى المراقبة\n"
               + "، ".join(f"{x['name']} ({x['ip']})" for x in added[:10]),
               "new_device")
    for ch in changes:
        log_event(time.time(), ch["name"], ch["new_ip"], "ip_change")
    if changes:
        notify("🔄 تغيّر عنوان IP لـ " + str(len(changes)) + " جهاز\n" +
               "، ".join(f"{x['name']}: {x['old_ip']} ← {x['new_ip']}" for x in changes[:10]),
               "new_device")
    return jsonify({"ok": True, "added": added, "skipped": skipped, "changes": changes})


@app.route("/api/discover", methods=["POST"])
def api_discover_now():
    guard = _write_guard()
    if guard:
        return guard
    if not DISC_ON:
        return jsonify({"ok": False,
                        "error": "أكمل عنوان الراوتر ومستخدمه وكلمة مروره في الإعدادات أولاً"}), 400
    if not DISCOVER_LOCK.acquire(False):
        return jsonify({"ok": False, "error": "الاكتشاف قيد التنفيذ بالفعل"}), 409
    try:
        new = run_discovery(live=True)
    except Exception as e:
        log(f"فشل الاكتشاف من اللوحة: {e}")
        return jsonify({"ok": False, "error": f"فشل الاكتشاف: {e}"}), 502
    finally:
        DISCOVER_LOCK.release()
    if new:
        for x in new:
            log_event(time.time(), x["name"], x["ip"], "new_device")
        notify(f"🆕 اكتُشف {len(new)} جهاز من الراوتر وأُضيف للمراقبة\n"
               + "، ".join(f"{x['name']} ({x['ip']})" for x in new[:10]), "new_device")
    bump_status()
    return jsonify({"ok": True, "new": new})


@app.route("/api/device/<name>/ports", methods=["POST"])
def api_device_ports(name):
    guard = _write_guard()
    if guard:
        return guard
    with LOCK:
        dev = DEVS.get(name)
        ip = dev["ip"] if dev else None
    if not ip:
        return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
    opened = check_ports(ip)
    with LOCK:
        if name in DEVS:
            DEVS[name]["ports"] = opened
            DEVS[name]["ports_at"] = time.time()
    return jsonify({"ok": True, "ports": opened, "checked": time.time()})


@app.route("/api/devices/<name>/test", methods=["POST"])
def api_device_test(name):
    guard = _write_guard()
    if guard:
        return guard
    with LOCK:
        dev = DEVS.get(name)
        if not dev:
            return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
        ip = dev["ip"]
    data = request.get_json(silent=True) or {}
    t0 = time.time()
    up, rtt = ping(ip)
    result = {
        "ok": True, "name": name, "ip": ip,
        "ping": {"up": bool(up), "rtt": rtt, "elapsed_ms": round((time.time() - t0) * 1000, 1)},
        "at": time.time(),
    }
    if data.get("snmp") and SNMP_ON:
        try:
            snmp_res = poll_device(name, force=True)
            result["snmp"] = {"ok": bool(snmp_res.get("ok")), "error": snmp_res.get("error", "")}
            state = snmp_snapshot(name)
            if state:
                result["snmp"]["summary"] = state.get("summary")
                result["snmp"]["at"] = state.get("at")
                result["snmp"]["sys"] = state.get("sys")
        except Exception as e:
            result["snmp"] = {"ok": False, "error": str(e)[:200]}
    if data.get("ports"):
        try:
            result["ports"] = check_ports(ip)
        except Exception as e:
            result["ports_error"] = str(e)[:200]
    return jsonify(result)


@app.route("/api/snmp/device/<name>")
def api_snmp_device(name):
    state = snmp_snapshot(name)
    if not state:
        return jsonify({"ok": False, "pending": True, "error_code": "no_data",
                        "error": "لم يُستعلم هذا الجهاز عبر SNMP بعد"})
    state["history"] = snmp_history(name)
    state["ok"] = bool(state.get("ok"))
    state["error"] = state.get("error") or ""
    return jsonify(state)


@app.route("/api/snmp/sensors/<name>")
def api_snmp_sensors(name):
    rng = request.args.get("range", "24h")
    if rng not in SAMPLE_RANGES:
        return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
    wanted = request.args.get("sensor", "").strip()[:40]
    with LOCK:
        dev = DEVS.get(name)
    if not dev:
        return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
    defs = (dev.get("limits") or {}).get("sensors") or []
    if wanted:
        defs = [s for s in defs if s["name"] == wanted]
    with SNMP_LOCK:
        state = SNMP_STATE.get(name) or {}
        latest = ({r["name"]: r for r in (state.get("sensors") or [])}
                  if state.get("ok") else {})

    seconds = SAMPLE_RANGES[rng]
    step = max(60, int(seconds / 240))
    since = time.time() - seconds
    sensors = []

    def sensor_rows(sql, args):
        try:
            return db_exec(sql, args)
        except Exception as e:
            log(f"تعذر قراءة سجل المستشعرات: {e}")
            return []

    for cfg in defs:
        item = dict(cfg)
        row = latest.get(cfg["name"]) or {}
        item["value"] = row.get("value")
        item["state"] = row.get("state") or "unknown"
        item["at"] = row.get("at") or state.get("at")
        if item["value"] is None:
            last = sensor_rows(
                "SELECT ts,value,state FROM sensor_samples "
                "WHERE name=? AND sensor=? ORDER BY ts DESC LIMIT 1",
                (name, cfg["name"]))
            if last:
                item["at"], item["value"], item["state"] = last[0], last[1], last[2] or "unknown"
        points = sensor_rows(
            """SELECT CAST(ts/? AS INTEGER)*?, AVG(value),
                      MAX(CASE state WHEN 'critical' THEN 2 WHEN 'warning' THEN 1
                                     WHEN 'ok' THEN 0 ELSE 3 END)
               FROM sensor_samples WHERE name=? AND sensor=? AND ts>=?
               GROUP BY 1 ORDER BY 1""",
            (step, step, name, cfg["name"], since))
        item["history"] = [[int(r[0]), None if r[1] is None else round(r[1], 3),
                            int(r[2] or 0)] for r in points]
        sensors.append(item)
    return jsonify({"name": name, "range": rng, "step": step, "since": since,
                    "at": time.time(), "sensors": sensors,
                    "snmp_at": state.get("at")})


@app.route("/api/snmp/poll", methods=["POST"])
def api_snmp_poll():
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()
    if name:
        result = poll_device(name)
        if not result.get("ok") and result.get("error") == "لم أجد الجهاز":
            return jsonify({"ok": False, "error": result["error"]}), 404
        return jsonify({"ok": bool(result.get("ok")), "result": result,
                        "error": result.get("error") or ""})
    result = poll_all(force=True)
    if not result.get("ok"):
        return jsonify(result), 409
    return jsonify(result)


@app.route("/api/snmp/test", methods=["POST"])
def api_snmp_test():
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    with LOCK:
        dev = DEVS.get(str(data.get("name") or "").strip())
        dev = dict(dev) if dev else None
    if dev:
        ip = dev["ip"]
        community, port, timeout, retries = _snmp_credentials(dev)
        profile = dev.get("profile", "auto")
    else:
        ip = str(data.get("ip") or "").strip()
        community = str(data.get("community") or SNMP.get("community") or "public").strip()
        port = _as_int(data.get("port", SNMP.get("port", 161)), 161, 1)
        timeout = _as_range(SNMP.get("timeout", 1.5), 1.5, 0.2, 15)
        retries = _as_int(SNMP.get("retries", 1), 1, 0)
        profile = str(data.get("profile") or "auto")
    if not valid_ip(ip):
        return jsonify({"ok": False, "error": "عنوان IP غير صالح"}), 400
    started = time.time()
    try:
        client = SNMPClient(ip, community, port=port, timeout=timeout, retries=retries)
        vals = client.get(list(SYS_OIDS.values()))
        descr = vals.get(SYS_OIDS["descr"])
        obj = vals.get(SYS_OIDS["objectid"])
        vendor = _detect_vendor(descr, obj, profile)
        cpu = _read_cpu(client, vendor)
        mem = _read_memory(client)
        ifaces, _prev, _in, _out = _read_interfaces(client, {}, time.time())
        sfp = _read_optical(client, vendor)
        wifi = _read_wifi(client, vendor)
        client.close()
        return jsonify({
            "ok": True, "ip": ip, "vendor": vendor,
            "sys": {"descr": str(descr or ""), "name": str(vals.get(SYS_OIDS["name"]) or ""),
                    "objectid": str(obj or ""),
                    "uptime": round((_num(vals.get(SYS_OIDS["uptime"])) or 0) / 100)},
            "cpu": cpu, "mem": mem,
            "counts": {"interfaces": len(ifaces), "sfp": len(sfp), "wifi": len(wifi)},
            "elapsed": round(time.time() - started, 2),
        })
    except (SNMPError, OSError) as e:
        return jsonify({"ok": False, "error": str(e) or "لا استجابة SNMP"}), 502


@app.route("/api/email/test", methods=["POST"])
def api_email_test():
    guard = _write_guard()
    if guard:
        return guard
    if not EMAIL.get("enabled"):
        return jsonify({"ok": False, "error": "شغّل البريد واحفظ إعدادات SMTP أولاً"}), 400
    err = email_send("نبض — رسالة تجريبية",
                     f"💓 رسالة تجريبية من نبض\nالوقت: {now_str()}\n"
                     f"إن وصلتك هذه الرسالة فإعداد البريد يعمل.")
    if err:
        return jsonify({"ok": False, "error": err}), 502
    return jsonify({"ok": True, "message": "أُرسلت الرسالة التجريبية"})


# ---------------------------------------------------------------- قاعدة البيانات والنسخ الاحتياطي
@app.route("/api/db/status")
def api_db_status():
    with CFG_LOCK:
        dbcfg = copy.deepcopy(CFG.get("database") or {})
    pgc = dict(dbcfg.get("postgres") or {})
    pgc.pop("password", None)  # لا تُرسل كلمة المرور إلى المتصفح
    return jsonify({"ok": True, "db": DBM.status(), "version": VERSION,
                    "settings": {"driver": dbcfg.get("driver") or "sqlite",
                                 "postgres": pgc,
                                 "backup": dbcfg.get("backup") or {}}})


@app.route("/api/db/health")
def api_db_health():
    """تقرير صحة قاعدة البيانات: زمن الاستجابة، التجمع، النسخ والتوصيات."""
    return jsonify({"ok": True, "health": DBM.health_report(), "version": VERSION})


@app.route("/api/db/backups")
def api_db_backups():
    return jsonify({"ok": True, "dir": DBM.backup_dir,
                    "settings": dict(DBM.backup_cfg),
                    "backups": DBM.list_backups()})


@app.route("/api/db/backup", methods=["POST"])
def api_db_backup_now():
    guard = _write_guard()
    if guard:
        return guard
    try:
        r = DBM.create_backup("manual")
        log_event(time.time(), "قاعدة البيانات", "", "backup")
        return jsonify(r)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)[:300]}), 500


@app.route("/api/db/external-sync", methods=["POST"])
def api_db_external_sync():
    guard = _write_guard()
    if guard:
        return guard
    return jsonify(DBM.sync_external())


@app.route("/api/db/restore-test", methods=["POST"])
def api_db_restore_test():
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    return jsonify(DBM.restore_test(data.get("name")))


@app.route("/api/db/settings", methods=["POST"])
def api_db_settings():
    guard = _write_guard()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    with CFG_LOCK:
        cfg = copy.deepcopy(CFG)
    dbc = cfg.get("database") or {}
    old_driver = str(dbc.get("driver") or "sqlite")
    if "driver" in data:
        dbc["driver"] = str(data.get("driver") or "sqlite")
    pg = dbc.get("postgres") or {}
    pg_in = data.get("postgres") or {}
    for k in ("host", "dbname", "user", "password", "sslmode", "bin_dir",
              "data_dir", "log_file"):
        if k in pg_in:
            pg[k] = str(pg_in.get(k) or "")
    if "port" in pg_in:
        pg["port"] = _as_int(pg_in.get("port"), 5432, 1)
    if "watchdog" in pg_in:
        wdv = pg_in.get("watchdog")
        pg["watchdog"] = (bool(wdv.get("enabled", True)) if isinstance(wdv, dict)
                          else bool(wdv))
    if "watchdog_seconds" in pg_in:
        pg["watchdog_seconds"] = _as_int(pg_in.get("watchdog_seconds"), 15, 5)
    if "pool_size" in pg_in:
        pg["pool_size"] = _as_int(pg_in.get("pool_size"), 8, 1)
    dbc["postgres"] = pg
    bk = dbc.get("backup") or {}
    bk_in = data.get("backup") or {}
    if "enabled" in bk_in:
        bk["enabled"] = bool(bk_in.get("enabled"))
    for k in ("interval_hours", "keep_daily", "keep_weekly", "keep_monthly"):
        if k in bk_in:
            bk[k] = _as_int(bk_in.get(k), bk.get(k, 1), 1 if k == "interval_hours" else 0)
    if "dir" in bk_in:
        bk["dir"] = str(bk_in.get("dir") or "backups")
    if "external" in bk_in:
        bk["external"] = str(bk_in.get("external") or "")
    if "external_keep" in bk_in:
        bk["external_keep"] = _as_int(bk_in.get("external_keep"), 30, 0)
    dbc["backup"] = bk
    cfg["database"] = dbc
    try:
        save_config_file(cfg)
        apply_runtime_config(cfg)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)[:300]}), 500
    new_driver = str(_normalize_config(cfg)["database"]["driver"])
    return jsonify({"ok": True, "restart_required": new_driver != old_driver,
                    "db": DBM.status()})


def _db_watchdog_async():
    try:
        DBM.ensure_postgres(force=True)
        if DBM.ensure_schema():
            log("تم التحقق من مخطط قاعدة البيانات بعد فحص المراقب.")
    except Exception as e:
        log(f"مراقب قاعدة البيانات: {e}")


@app.route("/api/db/watchdog", methods=["POST"])
def api_db_watchdog():
    """فحص يدوي غير متزامن: يعيد تشغيل PostgreSQL إذا كان متوقفاً."""
    guard = _write_guard()
    if guard:
        return guard
    with CFG_LOCK:
        driver = str((CFG.get("database") or {}).get("driver") or "sqlite")
    if driver not in ("postgres", "postgresql", "pg"):
        return jsonify({"ok": False, "error": "المراقبة متاحة مع PostgreSQL فقط"}), 400
    if not DBM.watchdog["enabled"]:
        return jsonify({"ok": False, "error": "المراقبة التلقائية متوقفة من الإعدادات"}), 400
    threading.Thread(target=_db_watchdog_async, daemon=True,
                     name="db-watchdog-manual").start()
    return jsonify({"ok": True, "started": True, "status": DBM.watchdog_status()})


@app.route("/api/db/migrate", methods=["POST"])
def api_db_migrate():
    guard = _write_guard()
    if guard:
        return guard
    r = DBM.migrate_from_sqlite()
    return jsonify(r), (200 if r.get("ok") else 400)


@app.route("/api/db/backups/<name>/download")
def api_db_backup_download(name):
    if not re.match(r"^nabd-\d{8}-\d{6}-[a-z0-9_-]+\.(db|sql)\.gz$", name or ""):
        return jsonify({"ok": False, "error": "اسم نسخة غير صالح"}), 400
    path = os.path.join(DBM.backup_dir, name)
    if not os.path.isfile(path):
        return jsonify({"ok": False, "error": "النسخة غير موجودة"}), 404
    return send_file(path, as_attachment=True, download_name=name,
                     mimetype="application/gzip")


@app.route("/api/db/backups/<name>", methods=["DELETE"])
def api_db_backup_delete(name):
    guard = _write_guard()
    if guard:
        return guard
    if DBM.delete_backup(name):
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "النسخة غير موجودة"}), 404


@app.route("/api/db/backups/<name>/restore", methods=["POST"])
def api_db_backup_restore(name):
    guard = _write_guard()
    if guard:
        return guard
    try:
        r = DBM.restore(name)
        log_event(time.time(), "قاعدة البيانات", "", "restore")
        return jsonify(r)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)[:300]}), 500


@app.route("/healthz")
def healthz():
    db_ok = True
    try:
        db_exec("SELECT 1")
    except Exception:
        db_ok = False
    with LOCK:
        devices = len(DEVS)
        net = NET["state"]
    return jsonify({"ok": db_ok, "time": time.time(), "devices": devices, "net": net})


@app.route("/api/health/system")
def api_health_system():
    """صحة النظام: التطبيق، دورة الفحص، SNMP، قاعدة البيانات، والنسخ."""
    now = time.time()
    with LOCK:
        devs = list(DEVS.values())
    counts = {"total": len(devs), "up": 0, "down": 0, "unreachable": 0, "unknown": 0}
    for d in devs:
        counts[d["eff"]] = counts.get(d["eff"], 0) + 1
    with SNMP_LOCK:
        poll = dict(SNMP_POLL_STATE)
        sources = [{"name": n, "ok": bool(s.get("ok")), "at": s.get("at"),
                    "error": str(s.get("error") or "")}
                   for n, s in SNMP_STATE.items()]
    sources.sort(key=lambda x: -(x["at"] or 0))
    data = {
        "ok": True, "now": now,
        "app": {"version": VERSION, "started": STARTED_AT,
                "uptime": max(0, now - STARTED_AT), "pid": os.getpid()},
        "devices": counts,
        "monitor": {"interval": INTERVAL, "last_cycle": LAST_CYCLE["at"],
                    "duration": LAST_CYCLE["duration"],
                    "workers": WORKERS},
        "snmp": {"enabled": bool(SNMP_ON), "poll": poll,
                 "sources_ok": sum(1 for s in sources if s["ok"]),
                 "sources_bad": sum(1 for s in sources if not s["ok"]),
                 "sources": sources[:60]},
        "maintenance": len(maintenance_map()),
        "alerts": alert_counts(),
        "role": g.role,
    }
    if g.role != auth.VIEWER:
        try:
            data["db"] = DBM.status()
        except Exception as e:
            data["db"] = {"error": str(e)}
        try:
            data["backup_dir"] = DBM.backup_dir
            data["backups"] = len(DBM.list_backups())
            data["external_backup"] = DBM.external_dir or ""
        except Exception:
            pass
    return jsonify(data)


@app.route("/api/collector/status")
def api_collector_status():
    """حالة محرك الفحص المستقل (للوحة والمراقبة الخارجية)."""
    payload = collector_payload(COLLECTOR_SERVICE)
    if PING_TRACKER is not None:
        with LOCK:
            names = list(DEVS)
        payload["failures"] = {name: PING_TRACKER.failures(name) for name in names}
    return jsonify(payload)


FAVICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
    '<stop stop-color="#2f81f7"/><stop offset="1" stop-color="#8b5cf6"/>'
    '</linearGradient></defs>'
    '<rect width="64" height="64" rx="15" fill="#0b131e"/>'
    '<rect x="2" y="2" width="60" height="60" rx="14" fill="none" '
    'stroke="url(#g)" stroke-opacity=".55" stroke-width="2"/>'
    '<path d="M6 34h12l5-12 8 24 6-18 4 6h17" fill="none" stroke="url(#g)" '
    'stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


@app.route("/favicon.svg")
@app.route("/favicon.ico")
def favicon():
    return Response(FAVICON, mimetype="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400"})


LOGIN_PAGE = """<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>تسجيل الدخول — نبض</title>
<script>try{var t=localStorage.getItem("nabd.theme")||(matchMedia("(prefers-color-scheme: light)").matches?"light":"dark");document.documentElement.dataset.theme=t}catch(e){}</script>
<style>
:root{color-scheme:dark;--bg:#0c1118;--surface:#131a23;--line:#33435a;--tx:#e8eef6;--mut:#97a6ba;--accent:#3d82f6;--bad:#ff6b63}
:root[data-theme="light"]{color-scheme:light;--bg:#f3f5f9;--surface:#fff;--line:#c9d2df;--tx:#151d29;--mut:#55657a;--accent:#2563d9;--bad:#c4302b}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;background:var(--bg);color:var(--tx);
  font-family:system-ui,"Segoe UI",Tahoma,Arial,sans-serif}
form{width:min(360px,100%);display:grid;gap:14px;padding:28px;background:var(--surface);border:1px solid var(--line);border-radius:16px}
h1{margin:0;font-size:22px}
p{margin:0;color:var(--mut);font-size:13px}
label{display:grid;gap:6px;font-size:13px;color:var(--mut)}
input,button{font:inherit;min-height:42px;border-radius:10px}
input{padding:8px 12px;border:1px solid var(--line);background:transparent;color:var(--tx)}
button{border:0;background:var(--accent);color:#fff;font-weight:700;cursor:pointer}
button:disabled{opacity:.6}
#msg{color:var(--bad);min-height:1.4em}
</style></head><body>
<form id="f">
  <div><h1>نبض</h1><p>أدخل كلمة مرور المدير أو المشغّل أو المشاهد</p></div>
  <label>كلمة المرور<input id="pw" type="password" autocomplete="current-password" required autofocus></label>
  <label id="code-wrap" hidden>رمز التحقق (MFA)<input id="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456"></label>
  <button id="go" type="submit">دخول</button>
  <p id="msg" role="alert"></p>
</form>
<script>
document.getElementById("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const go = document.getElementById("go"), msg = document.getElementById("msg");
  go.disabled = true; msg.textContent = "";
  try {
    const code = document.getElementById("code").value.trim();
    const r = await fetch("/api/login", {method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({password: document.getElementById("pw").value, code: code})});
    if (r.ok) { location.replace("/"); return; }
    const j = await r.json().catch(() => ({}));
    if (j.mfa_required) {
      document.getElementById("code-wrap").hidden = false;
      document.getElementById("code").focus();
    }
    msg.textContent = j.error || "تعذر الدخول";
  } catch (err) { msg.textContent = "تعذر الاتصال بالخادم"; }
  go.disabled = false;
});
</script></body></html>
"""

PAGE = """<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#0a1118">
<title>نبض — مراقبة الشبكة</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="نبض">
<link rel="apple-touch-icon" href="/icon.svg">
<script>try{var t=localStorage.getItem("nabd.theme")||(matchMedia("(prefers-color-scheme: light)").matches?"light":"dark");document.documentElement.dataset.theme=t}catch(e){}</script>
<link rel="stylesheet" href="/static/app.css?v=__V__"></head><body>
<svg xmlns="http://www.w3.org/2000/svg" style="display:none"><symbol id="i-devices" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></symbol><symbol id="i-incidents" viewBox="0 0 24 24"><path d="M13 2 4 14h7l-1 8 9-12h-7z"/></symbol><symbol id="i-infra" viewBox="0 0 24 24"><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01M8 9a6 6 0 0 1 8 0M5 6a10 10 0 0 1 14 0"/></symbol><symbol id="i-clients" viewBox="0 0 24 24"><path d="M2 8.5a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0M12 19.5h.01"/></symbol><symbol id="i-logout" viewBox="0 0 24 24"><path d="M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10"/></symbol><symbol id="i-map" viewBox="0 0 24 24"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 8v4M5 16v-2h14v2"/></symbol><symbol id="i-reports" viewBox="0 0 24 24"><path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/></symbol><symbol id="i-alerts" viewBox="0 0 24 24"><path d="M6 9a6 6 0 0 1 12 0c0 6 2 7 2 8H4c0-1 2-2 2-8M10 21h4"/></symbol><symbol id="i-events" viewBox="0 0 24 24"><path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/></symbol><symbol id="i-db" viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></symbol><symbol id="i-more" viewBox="0 0 24 24"><path d="M5 12h.01M12 12h.01M19 12h.01"/></symbol><symbol id="i-health" viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></symbol><symbol id="i-net" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></symbol><symbol id="i-settings" viewBox="0 0 24 24"><path d="M4 6h10M18 6h2M4 12h2M10 12h10M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="8" cy="12" r="2"/><circle cx="18" cy="18" r="2"/></symbol><symbol id="i-pause" viewBox="0 0 24 24"><path d="M9 5v14M15 5v14"/></symbol><symbol id="i-play" viewBox="0 0 24 24"><path d="M7 5l12 7-12 7z"/></symbol><symbol id="i-refresh" viewBox="0 0 24 24"><path d="M20 12a8 8 0 1 1-2.3-5.6M20 3v4h-4"/></symbol><symbol id="i-theme" viewBox="0 0 24 24"><path d="M21 13A9 9 0 1 1 11 3a7 7 0 0 0 10 10z"/></symbol><symbol id="i-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol><symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></symbol><symbol id="i-edit" viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16zM13 7l4 4"/></symbol><symbol id="i-trash" viewBox="0 0 24 24"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></symbol><symbol id="i-check" viewBox="0 0 24 24"><path d="M5 13l4 4 10-10"/></symbol><symbol id="i-warn" viewBox="0 0 24 24"><path d="M12 4 2 20h20zM12 10v4M12 17h.01"/></symbol></svg>
<div id="toastBox" class="toasts" aria-live="polite" aria-atomic="false"></div>
<header>
  <div class="brand">
    <span class="logo" aria-hidden="true"><svg viewBox="0 0 64 64" fill="none">
      <path d="M5 34h13l5-13 9 26 7-19 4 6h16" stroke="currentColor" stroke-width="5"
            stroke-linecap="round" stroke-linejoin="round"/></svg></span>
    <div><h1>نبض</h1><p>مراقبة الشبكة</p></div>
  </div>
  <div class="head-right">
    <span id="conn" class="conn live">مباشر</span>
    <span id="upd" class="muted"></span>
    <button id="snmpchip" class="btn ghost snmp-chip" type="button" title="اضغط للاستعلام عن SNMP الآن">SNMP</button>
    <button id="alertchip" class="btn ghost snmp-chip" type="button" title="مركز التنبيهات" aria-label="مركز التنبيهات"><svg class="i" aria-hidden="true"><use href="#i-alerts"/></svg><span id="alertchip-n">0</span></button>
    <button id="netbtn" class="btn ghost" type="button" title="فحص الشبكة والاكتشاف" aria-label="الشبكة"><svg class="i" aria-hidden="true"><use href="#i-net"/></svg><span class="btn-label">الشبكة</span></button>
    <button id="settingsbtn" class="btn ghost" type="button" title="الإعدادات والإشعارات" aria-label="الإعدادات"><svg class="i" aria-hidden="true"><use href="#i-settings"/></svg><span class="btn-label">الإعدادات</span></button>
    <button id="logoutbtn" class="btn ghost" type="button" title="تسجيل الخروج" aria-label="تسجيل الخروج" hidden><svg class="i" aria-hidden="true"><use href="#i-logout"/></svg></button>
    <button id="themebtn" class="btn ghost" type="button" title="الوضع الفاتح / الداكن" aria-label="تبديل المظهر"><svg class="i" aria-hidden="true"><use href="#i-theme"/></svg></button>
    <button id="installbtn" class="btn ghost" type="button" title="تثبيت التطبيق على جهازك" aria-label="تثبيت التطبيق" hidden><svg class="i" aria-hidden="true"><use href="#i-plus"/></svg><span class="btn-label">تثبيت</span></button>
    <button id="pause" class="btn ghost" type="button" title="إيقاف التحديث مؤقتاً" aria-label="إيقاف التحديث"><svg class="i" aria-hidden="true"><use href="#i-pause"/></svg></button>
    <button id="refresh" class="btn primary" type="button" aria-label="تحديث"><svg class="i" aria-hidden="true"><use href="#i-refresh"/></svg><span class="btn-label">تحديث</span></button>
  </div>
</header>
<div class="wrap">
  <div id="err" class="err" hidden></div>
  <div id="authwarn" class="warnbox" hidden>
    <span>اللوحة بلا كلمة مرور: أي جهاز على الشبكة يستطيع تعديلها أو حذف أجهزتها.</span>
    <button type="button" class="btn mini" id="authwarn-fix">تعيين كلمة مرور</button>
  </div>

  <div class="shell">
  <nav class="views" id="views" aria-label="أقسام اللوحة">
    <div class="nav-cap">المراقبة</div>
    <button type="button" data-view="devices" class="active"><svg class="i" aria-hidden="true"><use href="#i-devices"/></svg><span>الأجهزة</span></button>
    <button type="button" data-view="incidents" class=""><svg class="i" aria-hidden="true"><use href="#i-incidents"/></svg><span>الانقطاعات</span></button>
    <button type="button" data-view="infra" class=""><svg class="i" aria-hidden="true"><use href="#i-infra"/></svg><span>السويتشات</span></button>
    <button type="button" data-view="clients" class=""><svg class="i" aria-hidden="true"><use href="#i-clients"/></svg><span>المتصلون</span></button>
    <button type="button" data-view="alerts" class=""><svg class="i" aria-hidden="true"><use href="#i-alerts"/></svg><span>التنبيهات</span> <span id="alerts-badge" class="badge zero">0</span></button>
    <button type="button" data-view="health" class="extra"><svg class="i" aria-hidden="true"><use href="#i-health"/></svg><span>الصحة</span></button>
    <button type="button" data-view="map" class="extra"><svg class="i" aria-hidden="true"><use href="#i-map"/></svg><span>الخريطة</span></button>
    <div class="nav-cap">السجلات</div>
    <button type="button" data-view="reports" class="extra"><svg class="i" aria-hidden="true"><use href="#i-reports"/></svg><span>التقارير</span></button>
    <button type="button" data-view="events" class="extra"><svg class="i" aria-hidden="true"><use href="#i-events"/></svg><span>السجل</span></button>
    <button type="button" data-view="audit" class="extra"><svg class="i" aria-hidden="true"><use href="#i-more"/></svg><span>التدقيق</span></button>
    <button type="button" data-view="db" class="extra"><svg class="i" aria-hidden="true"><use href="#i-db"/></svg><span>البيانات</span></button>
    <button type="button" class="more-btn" id="more-btn" aria-expanded="false"><svg class="i" aria-hidden="true"><use href="#i-more"/></svg><span>المزيد</span></button>
    <div class="nav-foot"><span class="pulse"></span><span>المراقبة نشطة</span><small id="nav-ver">v2.6</small></div>
  </nav>
  <main class="main">

  <section id="view-devices" class="view">
  <section id="hero" class="hero" aria-live="polite">
    <span class="hero-dot"><svg class="i" aria-hidden="true"><use id="hero-icon" href="#i-refresh"/></svg></span>
    <div><h2 id="hero-title">جارٍ فحص الشبكة…</h2><p id="hero-sub"></p></div>
    <div id="net" class="net unknown">
      <span id="net-ico" hidden></span>
      <div><strong id="net-title">حالة الإنترنت قيد الفحص</strong><div id="net-sub" class="muted"></div></div>
    </div>
  </section>

  <section class="cards" id="summary-cards">
    <div class="card neutral clickable" data-filter="all" role="button" tabindex="0" title="عرض كل الأجهزة"><span class="k">إجمالي الأجهزة</span><b id="c-total">0</b></div>
    <div class="card ok clickable" data-filter="up" role="button" tabindex="0" title="عرض الأجهزة التي تعمل"><span class="k">تعمل</span><b id="c-up">0</b></div>
    <div class="card bad clickable" data-filter="down" role="button" tabindex="0" title="عرض الأجهزة المتوقفة"><span class="k">متوقفة</span><b id="c-down">0</b></div>
    <div class="card warn clickable" data-filter="unreachable" role="button" tabindex="0" title="عرض الأجهزة التي لا يمكن الوصول إليها"><span class="k">لا يمكن الوصول إليها</span><b id="c-unreachable">0</b></div>
    <div class="card clickable" data-filter="unknown" role="button" tabindex="0" title="عرض الأجهزة قيد الفحص"><span class="k">قيد الفحص</span><b id="c-unknown">0</b></div>
  </section>

  <div id="problems-panel" class="problems-panel" hidden></div>

  <details id="summary" class="summary" open>
    <summary>ملخص الأسبوع</summary>
    <div class="summary-grid">
      <div class="panel"><h3>انقطاعات الأجهزة يومياً</h3><div id="sum-days" class="daybars"></div>
        <div id="sum-read" class="muted" aria-live="polite"></div></div>
      <div class="panel"><h3>الأكثر انقطاعاً</h3><div id="sum-top" class="meters"></div></div>
      <div class="panel"><h3>حالة المجموعات</h3><div id="sum-groups" class="meters"></div></div>
    </div>
  </details>

  <div class="bar">
    <button id="add" class="btn primary" type="button"><svg class="i" aria-hidden="true"><use href="#i-plus"/></svg>إضافة جهاز</button>
    <input type="search" id="q" placeholder="بحث بالاسم أو العنوان أو المجموعة…" aria-label="بحث">
    <select id="group" aria-label="المجموعة"><option value="">كل المجموعات</option></select>
    <select id="kindFilter" aria-label="النوع">
      <option value="">كل الأنواع</option>
      <option value="router">راوتر</option>
      <option value="switch">سويتش</option>
      <option value="ap">نقطة وصول</option>
      <option value="server">سيرفر</option>
      <option value="camera">كاميرا</option>
      <option value="printer">طابعة</option>
      <option value="isp">مزود/إنترنت</option>
      <option value="device">جهاز</option>
    </select>
    <select id="filter" aria-label="الحالة">
      <option value="all">كل الحالات</option>
      <option value="problems">المشاكل فقط</option>
      <option value="down">متوقف</option>
      <option value="unreachable">لا يمكن الوصول</option>
      <option value="up">يعمل</option>
      <option value="unknown">قيد الفحص</option>
    </select>
    <select id="sort" aria-label="الترتيب">
      <option value="status">الحالة أولاً</option>
      <option value="name">الاسم</option>
      <option value="latency">الأبطأ أولاً</option>
    </select>
    <button id="customize-btn" class="btn ghost mini" type="button" title="إظهار/إخفاء ودجات اللوحة">تخصيص</button>
    <span id="count" class="muted" style="margin-inline-start:auto"></span>
  </div>
  <div class="filters-meta" id="filters-meta">
    <span class="chip" id="active-filters" hidden></span>
    <button id="clear-filters" class="btn mini linkish" type="button" hidden>مسح الفلاتر</button>
    <button id="save-filter" class="btn mini" type="button">حفظ الفلتر</button>
  </div>
  <div id="saved-filters" class="saved-filters"></div>


  <div class="scroll devices"><table>
    <thead><tr><th>الحالة</th><th>الاسم</th><th>العنوان</th><th class="col-kind">النوع</th>
    <th class="col-group">المجموعة</th><th class="col-parent">يتبع</th><th>التأخير</th><th>المدة</th>
    <th class="col-seen">آخر ظهور</th><th class="col-act">إجراءات</th></tr></thead>
    <tbody id="tb"></tbody>
  </table></div>

  <h2 id="talkers-title">أعلى استهلاك للحركة الآن <span class="muted">(SNMP)</span></h2>
  <div id="talkers" class="talkers"></div>

  <h2>آخر الأحداث <span id="evcount" class="muted"></span></h2>
  <div class="scroll"><table class="stack">
    <thead><tr><th>منذ</th><th>الجهاز</th><th>الحدث</th></tr></thead>
    <tbody id="ev"></tbody>
  </table></div>
  </section>

  <section id="view-clients" class="view" hidden>
    <div class="viewhead"><h2>المتصلون بنقاط الوصول</h2><span id="cl-hint" class="muted"></span></div>
    <div class="cards" id="cl-cards"></div>
    <div class="bar">
      <input id="cl-q" type="search" placeholder="بحث بالاسم أو IP أو MAC أو اسم الشبكة…">
      <select id="cl-ap" aria-label="نقطة الوصول"><option value="">كل نقاط الوصول</option></select>
      <select id="cl-state" aria-label="حالة الاتصال">
        <option value="">كل الحالات</option><option value="connected">متصل</option>
        <option value="weak">إشارة ضعيفة</option><option value="left">غير متصل</option>
        <option value="unknown">غير مؤكد</option><option value="new">غير معروف</option>
      </select>
      <button type="button" class="btn admin-only" id="cl-allknown">اعتبار الكل معروفاً</button>
    </div>
    <div id="cl-list" class="view"></div>
  </section>

  <section id="view-incidents" class="view" hidden>
    <div class="viewhead">
      <h2>الانقطاعات وأسبابها</h2>
      <span class="hint">السبب «مرجّح» ويعتمد على الأدلة المتاحة. اضغط «التفاصيل» لرؤيتها.</span>
    </div>
    <div class="bar">
      <input type="search" id="in-q" placeholder="بحث بالجهاز أو العنوان أو السبب…" aria-label="بحث في الانقطاعات">
      <select id="in-state" aria-label="حالة الانقطاع"><option value="all">الكل</option><option value="open">مستمر الآن</option><option value="closed">انتهى</option></select>
      <select id="in-kind" aria-label="نوع الانقطاع"><option value="">كل الأنواع</option><option value="device">جهاز</option><option value="port">منفذ</option><option value="reboot">إعادة تشغيل</option></select>
      <select id="in-days" aria-label="المدة"><option value="1">24 ساعة</option><option value="7" selected>7 أيام</option><option value="30">30 يوماً</option></select>
      <span id="in-count" class="muted" style="margin-inline-start:auto"></span>
    </div>
    <div id="in-list" class="inc-list"></div>
  </section>

  <section id="view-infra" class="view" hidden>
    <div class="viewhead">
      <h2>السويتشات ونقاط الوصول</h2>
      <span class="hint" id="if-hint"></span>
    </div>
    <div class="bar">
      <input type="search" id="if-q" placeholder="بحث بالاسم أو العنوان أو المنفذ أو العميل…" aria-label="بحث">
      <select id="if-type" aria-label="النوع"><option value="">الكل</option><option value="switch">سويتشات</option><option value="ap">أكسس بوينت</option><option value="router">راوترات</option></select>
      <select id="if-state" aria-label="الحالة"><option value="all">كل الحالات</option><option value="problems">المشاكل فقط</option></select>
    </div>
    <div id="if-list" class="infra-grid"></div>
  </section>

  <section id="view-map" class="view" hidden>
    <div class="viewhead">
      <h2>خريطة الشبكة</h2>
      <span class="hint" id="map-hint">اسحب العقد لإعادة ترتيبها، واضغط عقدة لعرض تفاصيلها.</span>
      <span class="spacer"></span>
      <input type="search" id="map-q" placeholder="بحث بالاسم أو IP" aria-label="بحث في الخريطة" style="max-width:170px">
      <select id="map-status" aria-label="حالة الأجهزة في الخريطة">
        <option value="all">كل الحالات</option>
        <option value="problems">المشاكل فقط</option>
        <option value="down">متوقف</option>
        <option value="unreachable">لا يمكن الوصول</option>
        <option value="up">يعمل</option>
        <option value="unknown">قيد الفحص</option>
        <option value="maint">وضع صيانة</option>
      </select>
      <select id="map-group" aria-label="مجموعة الأجهزة في الخريطة"><option value="">كل المجموعات</option></select>
      <button type="button" class="btn ghost mini" id="map-zoom-in" title="تكبير">＋</button>
      <button type="button" class="btn ghost mini" id="map-zoom-out" title="تصغير">－</button>
      <button type="button" class="btn ghost mini" id="map-fit">ملاءمة</button>
      <button type="button" class="btn ghost mini" id="map-reset">إعادة ترتيب</button>
    </div>
    <div class="mapwrap" id="mapwrap"></div>
    <div class="map-legend">
      <span><i style="background:var(--ok)"></i>يعمل</span>
      <span><i style="background:var(--bad)"></i>متوقف</span>
      <span><i style="background:var(--warn)"></i>لا يمكن الوصول</span>
      <span><i style="background:var(--off)"></i>قيد الفحص</span>
      <span><i style="background:var(--info)"></i>وضع صيانة</span>
      <span>الخطوط: تبعية الأجهزة (يتبع)</span>
    </div>
  </section>

  <section id="view-reports" class="view" hidden>
    <div class="viewhead">
      <h2>تقارير التوفر (SLA)</h2>
      <span class="spacer"></span>
      <div class="rangebar" id="rep-ranges">
        <button type="button" data-range="24h" class="active">24 ساعة</button>
        <button type="button" data-range="7d">7 أيام</button>
        <button type="button" data-range="30d">30 يوماً</button>
      </div>
      <a class="btn ghost mini" id="rep-export" href="/api/reports/export?range=24h">تصدير CSV</a>
      <a class="btn ghost mini" id="rep-export-html" href="/api/reports/export?range=24h&format=html" target="_blank" rel="noopener">تقرير PDF/طباعة</a>
    </div>
    <div class="cards" id="rep-cards"></div>
    <details id="smart-summary" class="summary" open>
      <summary>الملخص الذكي <span class="muted" id="sm-range"></span></summary>
      <div id="sm-body" class="panel" style="margin-top:8px">جارٍ حساب الملخص…</div>
    </details>
    <div class="hint" id="rep-hint" style="margin-bottom:9px">جارٍ حساب التقارير…</div>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الجهاز</th><th>التوفر</th><th>آخر 30 يوماً</th><th>متوسط التأخير</th>
      <th>انقطاعات</th><th>زمن التوقف</th><th>MTTR</th><th>CPU</th><th>الذاكرة</th>
      <th>ذروة الحركة</th><th>العينات</th></tr></thead>
      <tbody id="rep-tbody"></tbody>
    </table></div>
  </section>

  <section id="view-alerts" class="view" hidden>
    <div class="viewhead">
      <h2>مركز التنبيهات</h2>
      <span class="hint" id="alert-summary"></span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="alert-refresh">تحديث</button>
      <button type="button" class="btn ghost mini" id="alert-ackall">تأكيد الكل</button>
    </div>
    <div id="alert-list" class="alerts"></div>
    <div class="alert-list-head"><h2 style="margin:0">وضع الصيانة النشط</h2>
      <span class="hint" id="maint-count"></span></div>
    <div id="maint-list" class="alerts"></div>
  </section>

  <section id="view-events" class="view" hidden>
    <div class="viewhead">
      <h2>سجل الأحداث</h2>
      <span class="hint" id="ev-hint">آخر الأحداث المسجّلة في قاعدة البيانات</span>
      <span class="spacer"></span>
      <div class="rangebar" id="ev-ranges">
        <button type="button" data-range="24h" class="active">24 ساعة</button>
        <button type="button" data-range="7d">7 أيام</button>
        <button type="button" data-range="30d">30 يوماً</button>
        <button type="button" data-range="all">الكل</button>
      </div>
      <button type="button" class="btn ghost mini" id="ev-refresh">تحديث</button>
      <a class="btn ghost mini" id="ev-export" href="/api/events/export?range=24h">تصدير CSV</a>
    </div>
    <div class="bar">
      <input type="search" id="ev-q" placeholder="بحث بالاسم أو العنوان أو الحدث…" aria-label="بحث في السجل">
      <select id="ev-type" aria-label="نوع الحدث">
        <option value="">كل الأحداث</option>
        <option value="down">سقوط جهاز</option>
        <option value="up">عودة جهاز</option>
        <option value="unreachable">تعذر الوصول</option>
        <option value="new_device">جهاز جديد</option>
        <option value="ip_change">تغيّر عنوان IP</option>
        <option value="port_down">سقوط منفذ</option>
        <option value="high_cpu">ارتفاع CPU</option>
        <option value="high_mem">ارتفاع الذاكرة</option>
        <option value="high_rtt">ارتفاع التأخير</option>
        <option value="reboot">إعادة تشغيل</option>
        <option value="sfp_low">ضعف SFP</option>
        <option value="custom_sensor">مستشعر مخصص</option>
        <option value="maintenance_on">بدء صيانة</option>
        <option value="maintenance_off">انتهاء صيانة</option>
        <option value="new_client">جهاز غير معروف على الواي فاي</option>
      </select>
      <select id="ev-name" aria-label="الجهاز"><option value="">كل الأجهزة</option></select>
      <select id="ev-limit" aria-label="عدد النتائج">
        <option value="100">آخر 100</option>
        <option value="200" selected>آخر 200</option>
        <option value="500">آخر 500</option>
        <option value="1000">آخر 1000</option>
      </select>
      <span id="ev-count" class="muted" style="margin-inline-start:auto"></span>
    </div>
    <div class="cards" id="ev-cards"></div>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الوقت</th><th>منذ</th><th>الجهاز</th><th>العنوان</th><th>الحدث</th></tr></thead>
      <tbody id="ev-tbody"></tbody>
    </table></div>
  </section>

  <section id="view-health" class="view" hidden>
    <div class="viewhead">
      <h2>صحة النظام</h2>
      <span class="hint">حالة التطبيق وقاعدة البيانات ودورة الفحص وSNMP</span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="health-refresh">تحديث</button>
    </div>
    <div class="cards" id="health-cards"></div>
    <div class="panel" id="health-details" style="margin-top:10px"></div>
    <h3 style="margin:14px 0 6px">مصادر SNMP</h3>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الجهاز</th><th>الحالة</th><th>آخر قراءة</th><th>الخطأ</th></tr></thead>
      <tbody id="health-sources"></tbody>
    </table></div>
  </section>

  <section id="view-audit" class="view" hidden>
    <div class="viewhead">
      <h2>سجل التدقيق</h2>
      <span class="hint">من غيّر الإعدادات، أضاف/حذف جهازاً، عطّل تنبيهاً أو شغّل فحصاً</span>
      <span class="spacer"></span>
      <div class="rangebar" id="au-ranges">
        <button type="button" data-range="24h">24 ساعة</button>
        <button type="button" data-range="7d" class="active">7 أيام</button>
        <button type="button" data-range="30d">30 يوماً</button>
        <button type="button" data-range="all">الكل</button>
      </div>
      <button type="button" class="btn ghost mini" id="au-refresh">تحديث</button>
    </div>
    <div class="bar">
      <input type="search" id="au-q" placeholder="بحث (إجراء/جهاز/عنوان/دور)…" aria-label="بحث في سجل التدقيق">
      <span id="au-count" class="muted" style="margin-inline-start:auto"></span>
    </div>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الوقت</th><th>الدور</th><th>العنوان</th><th>الإجراء</th><th>الهدف</th><th>التفاصيل</th></tr></thead>
      <tbody id="au-tbody"></tbody>
    </table></div>
  </section>

  <section id="view-db" class="view" hidden>
    <div class="viewhead">
      <h2>قاعدة البيانات والنسخ الاحتياطي</h2>
      <span class="hint">محركان مجانيان بالكامل، ونسخ محلية تماماً بلا أي خدمة مدفوعة</span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="db-refresh">تحديث</button>
      <button type="button" class="btn mini" id="db-backup-now">نسخة الآن</button>
<button type="button" class="btn ghost mini" id="db-restore-test">اختبار استعادة</button>
<button type="button" class="btn ghost mini" id="db-ext-sync">مزامنة خارجية</button>
      <button type="button" class="btn ghost mini" id="db-wd-check">فحص/إصلاح الآن</button>
      <button type="button" class="btn ghost mini" id="db-health-btn">تقرير الصحة</button>
    </div>
    <div class="cards" id="db-status-cards"></div>
    <div class="msg" id="db-msg" hidden></div>
    <pre id="db-health-box" class="health-report" hidden></pre>
    <div class="viewhead" style="margin-top:12px">
      <h3 style="margin:0">الإعدادات</h3>
      <span class="hint" id="db-dir-hint"></span>
      <span class="spacer"></span>
      <button type="button" class="btn mini" id="db-save">حفظ</button>
    </div>
    <div class="bar">
      <label>المحرك
        <select id="db-driver">
          <option value="sqlite">SQLite (ملف واحد)</option>
          <option value="postgres">PostgreSQL</option>
        </select>
      </label>
      <label>كل ساعة<input id="db-interval" type="number" min="1" max="720"></label>
      <label>يومي<input id="db-keep-daily" type="number" min="1" max="365"></label>
      <label>أسبوعي<input id="db-keep-weekly" type="number" min="0" max="52"></label>
      <label>شهري<input id="db-keep-monthly" type="number" min="0" max="24"></label>
      <label style="flex:1">مجلد النسخ<input id="db-dir" maxlength="160" placeholder="backups"></label>
      <label><input type="checkbox" id="db-enabled"> تلقائي</label>
    </div>
    <div id="db-pg" class="bar" hidden>
      <label>المضيف<input id="db-host" maxlength="120"></label>
      <label>المنفذ<input id="db-port" type="number" min="1" max="65535"></label>
      <label>القاعدة<input id="db-name" maxlength="64"></label>
      <label>المستخدم<input id="db-user" maxlength="64"></label>
      <label>كلمة المرور<input id="db-password" type="password" maxlength="128" autocomplete="new-password"></label>
      <label style="flex:1">مسار bin<input id="db-bin" maxlength="200" placeholder="C:/.../bin"></label>
      <label style="flex:1">مجلد البيانات<input id="db-data-dir" maxlength="200" placeholder="اختياري — يُكتشف تلقائياً"></label>
      <label><input type="checkbox" id="db-watchdog"> مراقبة تلقائية</label>
      <label>الفحص (ث)<input id="db-wd-sec" type="number" min="5" max="600"></label>
      <label>الاتصالات المجمّعة<input id="db-pool-size" type="number" min="1" max="64" title="تقليل عدد عمليات PostgreSQL الخلفية يخفف أخطاء الذاكرة المشتركة"></label>
      <span class="hint" id="db-wd-hint"></span>
    </div>
    <div class="viewhead" style="margin-top:12px">
      <h3 style="margin:0">النسخ المتاحة</h3>
      <span class="hint" id="db-count"></span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="db-migrate">استيراد من SQLite</button>
    </div>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الوقت</th><th>السبب</th><th>الحجم</th><th>التحقق</th><th>إجراءات</th></tr></thead>
      <tbody id="db-tbody"></tbody>
    </table></div>
  </section>

  <div class="foot">نبض نسخة <span id="ver">2.6</span> · تحديث تلقائي كل <span id="intv">5</span> ثوانٍ</div>
  </main>
  </div>
</div>

<dialog id="dlg" class="modal" aria-labelledby="dtitle">
  <form id="df">
    <h3 id="dtitle">إضافة جهاز</h3>
    <div id="derr" class="err" hidden></div>
    <label>اسم الجهاز<input id="f-name" required maxlength="64" autocomplete="off"></label>
    <label>عنوان IP<input id="f-ip" required inputmode="numeric" maxlength="15" placeholder="192.168.1.10" autocomplete="off"></label>
    <label>النوع<input id="f-kind" list="dl-kinds" maxlength="32" placeholder="device"></label>
    <label>المجموعة<input id="f-group" list="dl-groups" maxlength="64" placeholder="عام"></label>
    <label>يتبع جهازاً (اختياري)<input id="f-parent" list="dl-parents" maxlength="64"></label>
    <div class="grid2">
      <label>مراقبة SNMP
        <select id="f-snmp">
          <option value="auto">تلقائي (حسب النوع)</option>
          <option value="on">مفعّلة دائماً</option>
          <option value="off">متوقفة</option>
        </select>
      </label>
      <label>نوع SNMP
        <select id="f-profile">
          <option value="auto">اكتشاف تلقائي</option>
          <option value="mikrotik">MikroTik / RouterOS</option>
          <option value="ubiquiti">Ubiquiti / AirMAX</option>
          <option value="generic">عام (IF-MIB)</option>
        </select>
      </label>
    </div>
    <label>مجتمع SNMP خاص بهذا الجهاز (اختياري)<input id="f-community" maxlength="64" autocomplete="off" placeholder="اتركه فارغاً لاستخدام المجتمع العام"></label>
    <label>منفذ الجهاز على الأب (لتشخيص أدق، مثل ether3)<input id="f-parent-port" maxlength="64" autocomplete="off" placeholder="اختياري"></label>
    <div id="f-community-clear-row" hidden><div class="checks"><label><input id="f-community-clear" type="checkbox"> حذف المجتمع الخاص واستخدام العام</label></div></div>
    <details id="f-limits-box">
      <summary>عتبات التنبيه لهذا الجهاز (اختياري)</summary>
      <div class="grid2">
        <label>حد CPU (%)<input id="f-cpu-warn" type="number" min="1" max="100" placeholder="افتراضي"></label>
        <label>حد الذاكرة (%)<input id="f-mem-warn" type="number" min="1" max="100" placeholder="افتراضي"></label>
        <label>حد التأخير (ms)<input id="f-rtt-warn" type="number" min="1" max="600000" placeholder="افتراضي"></label>
        <label>حد ضعف SFP (dBm)<input id="f-sfp-min" type="number" min="-60" max="10" step="0.5" placeholder="افتراضي"></label>
      </div>
      <div class="hint">اترك أي حقل فارغاً لاستخدام الحد العام من الإعدادات.</div>
    </details>
    <details id="f-sensors-box">
      <summary>مستشعرات SNMP مخصصة (حتى 16 مستشعراً)</summary>
      <div id="f-sensors"></div>
      <div class="modal-actions">
        <button type="button" class="btn mini" id="f-sensor-add">إضافة مستشعر</button>
      </div>
      <div class="hint">اكتب OID كاملاً مثل 1.3.6.1.4.1.14988.1.1.3.10.0. حدّدا التحذير والخطر بالوحدة بعد الضرب في معامل Scale، وفعّل «قيمة منخفضة خطرة» لدرجات الحرارة السالبة أو قوة الإشارة.</div>
    </details>
    <datalist id="dl-kinds">
      <option value="router"></option><option value="internet"></option><option value="isp"></option>
      <option value="switch"></option><option value="dvr"></option><option value="camera"></option>
      <option value="server"></option><option value="wifi"></option><option value="printer"></option>
      <option value="device"></option>
    </datalist>
    <datalist id="dl-groups"></datalist>
    <datalist id="dl-parents"></datalist>
    <div class="modal-actions">
      <button type="submit" class="btn primary">حفظ</button>
      <button type="button" class="btn ghost" id="dcancel">إلغاء</button>
    </div>
  </form>
</dialog>

<dialog id="settings" class="modal wide" aria-labelledby="stitle">
  <form id="settings-form">
    <h3 id="stitle">الإعدادات والإشعارات</h3>
    <div id="s-msg" class="msg" hidden></div>

    <div class="sect">
      <h4>المراقبة</h4>
      <div class="grid2">
        <label>فحص كل كم ثانية<input id="s-interval" type="number" min="2" max="3600"></label>
        <label>حد الفشل قبل اعتبار الجهاز متوقفاً<input id="s-thresh" type="number" min="1" max="50"></label>
        <label>عدد الفحوصات المتوازية<input id="s-workers" type="number" min="1" max="512"></label>
        <label>مهلة الفحص الواحد (ثانية)<input id="s-timeout" type="number" min="0.5" max="30" step="0.5"></label>
        <label>الاحتفاظ بالأحداث (أيام)<input id="s-retention" type="number" min="1" max="3650"></label>
        <label>ساعة التقرير اليومي (0-23، فارغ = إلغاء)<input id="s-heartbeat" type="number" min="0" max="23" placeholder="8"></label>
        <label>تحديث اللوحة كل كم ثانية<input id="s-live" type="number" min="2" max="120"></label>
      </div>
    </div>

    <div class="sect">
      <h4>إشعارات البوت</h4>
      <div class="checks">
        <label><input type="checkbox" id="n-device_down"> سقوط جهاز</label>
        <label><input type="checkbox" id="n-device_up"> رجوع جهاز</label>
        <label><input type="checkbox" id="n-internet"> انقطاع/عودة الإنترنت</label>
        <label><input type="checkbox" id="n-new_device"> جهاز جديد مكتشف</label>
        <label><input type="checkbox" id="n-daily_report"> التقرير اليومي</label>
        <label><input type="checkbox" id="n-port_down"> سقوط منفذ</label>
        <label><input type="checkbox" id="n-high_cpu"> ارتفاع CPU</label>
        <label><input type="checkbox" id="n-high_mem"> ارتفاع الذاكرة</label>
        <label><input type="checkbox" id="n-high_rtt"> ارتفاع التأخير</label>
        <label><input type="checkbox" id="n-sfp_low"> ضعف إشارة SFP</label>
        <label><input type="checkbox" id="n-custom_sensor"> مستشعر مخصص</label>
        <label><input type="checkbox" id="n-new_client"> جهاز غير معروف على الواي فاي</label>
      </div>
      <div class="hint">تُطبَّق الاختيارات فوراً على كل الإشعارات القادمة.</div>
    </div>

    <div class="sect">
      <h4>تيليجرام</h4>
      <label>توكن البوت<input id="s-token" type="password" autocomplete="off" placeholder="اتركه فارغاً للإبقاء على التوكن الحالي"></label>
      <div id="s-token-hint" class="hint"></div>
      <label>chat_id (واحد أو أكثر، مفصولة بفاصلة)<input id="s-chats" autocomplete="off" placeholder="مثال: 123456789"></label>
      <div class="modal-actions">
        <button type="button" class="btn" id="tg-test">إرسال رسالة تجريبية</button>
        <button type="button" class="btn ghost" id="tg-chats">جلب chat_id من رسائل البوت</button>
      </div>
      <div id="tg-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>فحص الشبكة</h4>
      <label>الشبكات المفحوصة (مثل 192.168.1, 10.0.0 — فارغ = شبكات هذا الجهاز تلقائياً)
        <input id="s-scan-subnets" placeholder="192.168.1, 172.16.0"></label>
      <div id="s-scan-hint" class="hint"></div>
      <label>إعادة الفحص تلقائياً كل كم دقيقة (0 = يدوي فقط)
        <input id="s-scan-auto" type="number" min="0" max="10080"></label>
    </div>

    <div class="sect">
      <h4>الاكتشاف من راوتر مايكروتك (اختياري)</h4>
      <div class="grid2">
        <label>عنوان الراوتر<input id="s-disc-host" placeholder="192.168.1.1" autocomplete="off"></label>
        <label>مستخدم القراءة فقط<input id="s-disc-user" autocomplete="off"></label>
        <label>كلمة مرور المستخدم<input id="s-disc-pass" type="password" autocomplete="off" placeholder="اتركها فارغة للإبقاء"></label>
        <label>منفذ API<input id="s-disc-port" type="number" min="1" max="65535"></label>
        <label>إعادة الاكتشاف كل كم دقيقة (0 = إيقاف)<input id="s-disc-auto" type="number" min="0" max="10080"></label>
      </div>
      <div class="hint">ينشئ الأجهزة المكتشفة تلقائياً في المراقبة. يمكنك أيضاً الاكتشاف يدوياً من زر «الشبكة».</div>
    </div>

    <div class="sect">
      <h4>SNMP — السويتشات والمنافذ واللاسلكي</h4>
      <label class="checks" style="color:var(--tx);font-size:13.5px">
        <span style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" id="s-snmp-on"> تشغيل مراقبة SNMP الدورية
        </span>
      </label>
      <div class="grid2">
        <label>مجتمع SNMP (community)<input id="s-snmp-community" autocomplete="off" placeholder="محفوظ — اكتب قيمة جديدة لتغييره"></label>
        <label>منفذ SNMP<input id="s-snmp-port" type="number" min="1" max="65535"></label>
        <label>فترة الاستعلام (ثانية)<input id="s-snmp-poll" type="number" min="10" max="3600"></label>
        <label>المهلة (ثانية)<input id="s-snmp-timeout" type="number" min="0.2" max="15" step="0.1"></label>
        <label>عدد المحاولات<input id="s-snmp-retries" type="number" min="0" max="5"></label>
        <label>حد تنبيه CPU (%)<input id="s-snmp-cpu" type="number" min="1" max="100"></label>
        <label>حد تنبيه الذاكرة (%)<input id="s-snmp-mem" type="number" min="1" max="100"></label>
        <label>حد تنبيه التأخير (ms)<input id="s-snmp-rtt" type="number" min="1" max="600000" step="1"></label>
        <label>حد ضعف SFP (dBm)<input id="s-snmp-sfp" type="number" min="-60" max="10" step="0.5"></label>
        <label>نقاط رسم الحركة<input id="s-snmp-history" type="number" min="10" max="1440"></label>
        <label>تبريد التنبيه (دقيقة)<input id="s-snmp-cooldown" type="number" min="0" max="1440"></label>
      </div>
      <div class="hint" id="s-snmp-hint"></div>
      <div class="modal-actions">
        <input id="s-snmp-test-ip" placeholder="عنوان IP لاختبار سريع (اختياري)" style="max-width:260px" autocomplete="off">
        <button type="button" class="btn" id="snmp-test">اختبار SNMP</button>
        <button type="button" class="btn ghost" id="snmp-poll">⟳ استعلام كل الأجهزة الآن</button>
      </div>
      <div id="snmp-msg" class="msg" hidden></div>
      <div class="hint">يفتح SNMP على الأجهزة: MikroTik → IP → SNMP، ثم فعّل وحدّد community. للقراءة فقط أنشئ مجتمعاً منفصلاً.</div>
    </div>

    <div class="sect">
      <h4>السجل التاريخي والتقارير (SLA)</h4>
      <label class="checks" style="color:var(--tx);font-size:13.5px">
        <span style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" id="m-enabled"> حفظ القياسات في قاعدة البيانات
        </span>
      </label>
      <div class="grid2">
        <label>فترة العينة (ثانية)<input id="m-seconds" type="number" min="10" max="86400"></label>
        <label>الاحتفاظ بالتفاصيل (أيام)<input id="m-days" type="number" min="1" max="3650"></label>
        <label>الاحتفاظ بالمتوسطات الساعية (أيام)<input id="m-rollup-days" type="number" min="1" max="3650"></label>
      </div>
      <label class="checks" style="color:var(--tx);font-size:13.5px">
        <span style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" id="m-rollup"> ضغط القديم إلى متوسطات بالساعة
        </span>
      </label>
      <div class="hint">تُحفظ نقطة لكل جهاز (ping + SNMP). مع التفعيل تُبقى التفاصيل ٧ أيام كحد أقصى، وتُحفظ المتوسطات الساعية أطول لتقارير ٣٠/٩٠ يوماً.</div>
    </div>

    <div class="sect">
      <h4>البريد الإلكتروني (SMTP)</h4>
      <label class="checks" style="color:var(--tx);font-size:13.5px">
        <span style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" id="e-enabled"> إرسال الإشعارات بالبريد
        </span>
      </label>
      <div class="grid2">
        <label>خادم SMTP<input id="e-host" placeholder="smtp.example.com" autocomplete="off"></label>
        <label>المنفذ<input id="e-port" type="number" min="1" max="65535"></label>
        <label>المستخدم<input id="e-user" autocomplete="off"></label>
        <label>كلمة المرور<input id="e-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للإبقاء"></label>
        <label>بريد المرسل (from)<input id="e-from" placeholder="nabd@example.com" autocomplete="off"></label>
        <label>بريد المستلمين (مفصول بفاصلة)<input id="e-to" placeholder="admin@example.com" autocomplete="off"></label>
      </div>
      <div class="checks">
        <label><input type="checkbox" id="e-tls"> STARTTLS (منفذ 587 عادة)</label>
        <label><input type="checkbox" id="e-ssl"> SSL مباشر (منفذ 465 عادة)</label>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn" id="email-test">إرسال بريد تجريبي</button>
      </div>
      <div id="email-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>Webhook — إشعارات JSON</h4>
      <label class="checks" style="color:var(--tx);font-size:13.5px">
        <span style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" id="w-enabled"> إرسال الإشعارات إلى Webhook
        </span>
      </label>
      <label>رابط الاستقبال<input id="w-url" type="url" placeholder="https://hooks.example.com/nabd" autocomplete="off"></label>
      <label>Slack Incoming Webhook (اختياري)<input id="w-slack" type="url" placeholder="https://hooks.slack.com/services/…" autocomplete="off"></label>
      <label>Microsoft Teams Webhook (اختياري)<input id="w-teams" type="url" placeholder="https://outlook.office.com/webhook/…" autocomplete="off"></label>
      <label>مفتاح التوقيع السري (اختياري)<input id="w-secret" type="password" autocomplete="new-password" placeholder="اتركه فارغاً للإبقاء"></label>
      <label class="checks" style="color:var(--mut);font-size:12.5px">
        <input type="checkbox" id="w-clear-secret"> إزالة المفتاح الحالي
      </label>
      <label>الأنواع المرسلة — اختر واحدة أو أكثر (بدون اختيار = كل الأنواع)
        <select id="w-kinds" multiple size="5">
          <option value="device_down">سقوط جهاز</option>
          <option value="device_up">عودة جهاز</option>
          <option value="internet">انقطاع/عودة الإنترنت</option>
          <option value="new_device">جهاز جديد</option>
          <option value="daily_report">التقرير اليومي</option>
          <option value="port_down">سقوط منفذ</option>
          <option value="high_cpu">ارتفاع CPU</option>
          <option value="high_mem">ارتفاع الذاكرة</option>
          <option value="high_rtt">ارتفاع التأخير</option>
          <option value="sfp_low">ضعف إشارة SFP</option>
          <option value="custom_sensor">مستشعر مخصص</option>
        </select>
      </label>
      <div class="hint">يُرسل الطلب JSON مع ترويسات X-Nabd-Event وX-Nabd-Signature (HMAC-SHA256 عند وجود مفتاح سري). يعمل مع تيليجرام والبريد معاً.</div>
      <div class="modal-actions">
        <button type="button" class="btn" id="w-test">إرسال إشعار تجريبي</button>
      </div>
      <div id="w-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>اللوحة</h4>
      <div class="grid2">
        <label>كلمة مرور جديدة (فارغة = بدون تغيير)<input id="s-dash-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للإبقاء"></label>
        <label>كلمة مرور المشاهد (يرى ولا يعدّل)<input id="s-viewer-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للإبقاء"></label>
        <label>كلمة مرور المشغّل (عمليات دون إعدادات/نسخ)<input id="s-oper-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للإبقاء"></label>
        <label>منفذ اللوحة (يتطلب إعادة تشغيل)<input id="s-dash-port" type="number" min="1" max="65535"></label>
        <label>محاولات الدخول قبل الحظر<input id="s-auth-fails" type="number" min="3" max="20" title="بعد تكرار المحاولات الفاشلة من نفس العنوان يُحظر مؤقتاً"></label>
        <label>مدة الحظر (ثانية)<input id="s-auth-block" type="number" min="30" max="86400"></label>
      </div>
      <label class="checks" style="color:var(--mut);font-size:12.5px">
        <input type="checkbox" id="s-dash-clear"> إزالة كلمة المرور الحالية (غير مستحسن)
      </label>
      <label class="checks" style="color:var(--mut);font-size:12.5px">
        <input type="checkbox" id="s-viewer-clear"> إلغاء حساب المشاهد
      </label>
      <label class="checks" style="color:var(--mut);font-size:12.5px">
        <input type="checkbox" id="s-oper-clear"> إلغاء حساب المشغّل
      </label>
    </div>

    <div class="sect">
      <h4>التحقق بخطوتين (MFA)</h4>
      <div id="mfa-box" class="hint">جارٍ الفحص…</div>
      <div class="grid2" id="mfa-pending" hidden>
        <label>المفتاح (أضفه إلى تطبيق المصادقة)<input id="mfa-secret" readonly></label>
        <label>رمز التحقق (6 أرقام)<input id="mfa-code" inputmode="numeric" maxlength="6" placeholder="123456"></label>
      </div>
      <div class="bar">
        <button type="button" class="btn mini" id="mfa-enroll">تفعيل</button>
        <button type="button" class="btn mini" id="mfa-confirm" hidden>تأكيد الرمز</button>
        <button type="button" class="btn mini ghost" id="mfa-disable" hidden>إيقاف (يتطلب رمزاً)</button>
      </div>
      <div id="mfa-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>رموز API (للتكاملات بدل مشاركة كلمة المرور)</h4>
      <div class="grid2">
        <label>الاسم<input id="tok-name" maxlength="64" placeholder="مثل: grafana"></label>
        <label>الدور<select id="tok-role">
          <option value="viewer">مشاهد</option>
          <option value="operator">مشغّل</option>
          <option value="admin">مدير</option>
        </select></label>
        <label>الصلاحية (أيام، 0 = بلا انتهاء)<input id="tok-days" type="number" min="0" value="90"></label>
      </div>
      <div class="bar"><button type="button" class="btn mini" id="tok-create">إنشاء رمز</button></div>
      <div id="tok-new" class="hint" hidden></div>
      <div class="scroll"><table class="stack">
        <thead><tr><th>الاسم</th><th>الدور</th><th>أُنشئ</th><th>آخر استعمال</th><th>ينتهي</th><th></th></tr></thead>
        <tbody id="tok-tbody"></tbody>
      </table></div>
      <div id="tok-msg" class="msg" hidden></div>
    </div>

    <div class="modal-actions">
      <button type="submit" class="btn primary">حفظ الإعدادات</button>
      <button type="button" class="btn ghost" id="s-cancel">إغلاق</button>
      <span class="hint" style="margin-inline-start:auto">تُحفظ في config.yaml وتُطبَّق دون إعادة تشغيل (عدا المنفذ).</span>
    </div>
  </form>
</dialog>

<dialog id="network" class="modal wide" aria-labelledby="ntitle">
  <form id="network-form" onsubmit="return false">
    <h3 id="ntitle">فحص الشبكة والاكتشاف</h3>
    <div id="scan-msg" class="msg" hidden></div>
    <div class="scan-head">
      <button type="button" class="btn primary" id="scan-start">بدء فحص الشبكة</button>
      <button type="button" class="btn" id="scan-discover">اكتشاف من الراوتر</button>
      <span id="scan-status" class="hint" style="margin-inline-start:auto"></span>
    </div>
    <div class="scan-progress"><i id="scan-fill"></i></div>
    <div class="scan-wrap"><table>
      <thead><tr><th><input type="checkbox" id="scan-all" aria-label="تحديد الكل"></th>
      <th>العنوان</th><th>الاسم</th><th>النوع</th><th>المجموعة</th><th>التأخير</th><th>المنافذ</th><th>الحالة</th></tr></thead>
      <tbody id="scan-tbody"></tbody>
    </table></div>
    <div class="hint" id="scan-summary">لم يبدأ الفحص بعد.</div>
    <div class="modal-actions">
      <button type="button" class="btn primary" id="scan-addsel">إضافة المحدد للمراقبة</button>
      <button type="button" class="btn ghost" id="scan-addall">إضافة كل الجديد</button>
      <button type="button" class="btn ghost" id="scan-close" style="margin-inline-start:auto">إغلاق</button>
    </div>
  </form>
</dialog>

<dialog id="cl-name" class="modal" aria-labelledby="cl-name-title">
  <form method="dialog" id="cl-name-form">
    <h3 id="cl-name-title">تسمية الجهاز</h3>
    <div id="cl-name-mac" class="muted"></div>
    <label>الاسم<input id="cl-name-input" maxlength="64" placeholder="مثل: هاتف سامي"></label>
    <div id="cl-name-err" class="err" hidden></div>
    <div class="modal-actions">
      <button type="submit" class="btn primary">حفظ كجهاز معروف</button>
      <button type="button" class="btn ghost" id="cl-name-cancel">إلغاء</button>
    </div>
  </form>
</dialog>
<dialog id="customize" class="modal" aria-labelledby="cust-title">
  <form method="dialog">
    <h3 id="cust-title">تخصيص اللوحة</h3>
    <p class="hint">اختر الودجات التي تريد إظهارها — تُحفظ في هذا المتصفح.</p>
    <div id="widget-list" class="widget-list"></div>
    <label class="checks" style="margin-top:10px;color:var(--mut);font-size:12.5px">
      <input type="checkbox" id="w-notif"> إشعارات النظام عند السقوط/العودة (عند إخفاء الصفحة)
    </label>
    <div class="modal-actions">
      <button type="submit" class="btn primary">تم</button>
    </div>
  </form>
</dialog>
<dialog id="firstrun" class="modal" aria-labelledby="fr-title">
  <form method="dialog" id="firstrun-form">
    <h3 id="fr-title">أهلاً بك في نبض 👋</h3>
    <p class="hint">ثلاث خطوات سريعة للبدء — يمكنك تخطيها الآن والإكمال من الإعدادات لاحقاً.</p>
    <label>1) كلمة مرور المدير (مستحسن)<input id="fr-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للمتابعة بدون كلمة مرور"></label>
    <div class="grid2">
      <label>2) أول جهاز — الاسم<input id="fr-name" placeholder="مثل: Router-Main"></label>
      <label>عنوان IP<input id="fr-ip" placeholder="192.168.1.1"></label>
    </div>
    <label>3) SNMP community (اختياري)<input id="fr-comm" placeholder="مثل: read-only-community"></label>
    <div id="fr-msg" class="msg" hidden></div>
    <div class="modal-actions">
      <button type="button" class="btn primary" id="fr-save">حفظ والبدء</button>
      <button type="button" class="btn ghost" id="fr-skip">تخطي الآن</button>
    </div>
  </form>
</dialog>
<dialog id="detail" class="modal wide" aria-labelledby="dettitle">
  <form id="detail-form" onsubmit="return false">
    <h3 id="dettitle">تفاصيل الجهاز</h3>
    <dl id="det-body" class="detail-grid"></dl>

    <div class="sect">
      <h4>مراقبة SNMP <span id="det-snmp-at" class="hint"></span></h4>
      <div class="tabs" id="det-tabs">
        <button type="button" data-tab="system" class="active">النظام</button>
        <button type="button" data-tab="ports">المنافذ</button>
        <button type="button" data-tab="sfp">SFP الضوئي</button>
        <button type="button" data-tab="wifi">اللاسلكي</button>
        <button type="button" data-tab="sensors">مستشعراتي</button>
        <button type="button" data-tab="traffic">الحركة</button>
      </div>
      <div id="det-pane" class="snmp-pane"><span class="hint">جارٍ جلب بيانات SNMP…</span></div>
      <div class="modal-actions">
        <button type="button" class="btn" id="det-snmp-poll">⟳ استعلام SNMP الآن</button>
        <button type="button" class="btn ghost" id="det-snmp-test">اختبار SNMP</button>
        <span class="hint" id="det-snmp-hint" style="margin-inline-start:auto"></span>
      </div>
    </div>

    <div class="sect">
      <h4>وضع الصيانة</h4>
      <div class="hint" id="det-maint-hint">غير مفعّل — تُرسل التنبيهات عند أي مشكلة.</div>
      <div class="modal-actions">
        <button type="button" class="btn mini" data-maint="30">30 دقيقة</button>
        <button type="button" class="btn mini" data-maint="120">ساعتان</button>
        <button type="button" class="btn mini" data-maint="480">8 ساعات</button>
        <button type="button" class="btn mini" data-maint="1440">24 ساعة</button>
        <button type="button" class="btn mini ghost" data-maint="0">إيقاف</button>
      </div>
    </div>

    <div class="sect">
      <h4>المنافذ والخدمات المفتوحة (TCP)</h4>
      <div id="det-ports" class="ports"><span class="hint">لم يُفحص بعد.</span></div>
      <div id="det-msg" class="msg" hidden></div>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn primary" id="det-check">فحص منافذ TCP الآن</button>
      <button type="button" class="btn ghost" id="det-close" style="margin-inline-start:auto">إغلاق</button>
    </div>
  </form>
</dialog>

<dialog id="maint" class="modal" aria-labelledby="mtitle">
  <form onsubmit="return false">
    <h3 id="mtitle">وضع الصيانة</h3>
    <div id="maint-text" class="hint"></div>
    <div class="modal-actions" id="maint-opts">
      <button type="button" class="btn" data-min="30">30 دقيقة</button>
      <button type="button" class="btn" data-min="120">ساعتان</button>
      <button type="button" class="btn" data-min="480">8 ساعات</button>
      <button type="button" class="btn" data-min="1440">24 ساعة</button>
      <button type="button" class="btn ghost" data-min="0">إيقاف الصيانة</button>
    </div>
    <hr style="border:0;border-top:1px solid var(--line);margin:12px 0">
    <h4 style="margin:0 0 6px">صيانة أسبوعية متكررة</h4>
    <div class="grid2">
      <label>النطاق<select id="ms-scope"></select></label>
      <label>اليوم<select id="ms-day">
        <option value="0">الإثنين</option><option value="1">الثلاثاء</option>
        <option value="2">الأربعاء</option><option value="3">الخميس</option>
        <option value="4">الجمعة</option><option value="5">السبت</option>
        <option value="6">الأحد</option>
      </select></label>
      <label>البداية<input id="ms-start" type="time" value="02:00"></label>
      <label>المدة (دقائق)<input id="ms-dur" type="number" min="5" max="1440" value="60"></label>
    </div>
    <div class="modal-actions"><button type="button" class="btn mini" id="ms-add">إضافة الجدول</button></div>
    <div id="ms-list" class="alerts"></div>
    <div class="modal-actions">
      <button type="button" class="btn ghost" id="maint-close" style="margin-inline-start:auto">إغلاق</button>
    </div>
  </form>
</dialog>

<script src="/static/app.js?v=__V__" defer></script></body></html>"""


@app.route("/")
def index():
    return Response(PAGE, mimetype="text/html")


STATIC_DIR = os.path.join(BASE, "static")


def _static_ver(name):
    """بصمة قصيرة لمحتوى الملف الثابت لتفادي الكاش القديم بعد كل تحديث."""
    try:
        with open(os.path.join(STATIC_DIR, name), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:10]
    except OSError:
        return str(VERSION)


# يثبّت رقم الإصدار في روابط CSS/JS: كل تعديل يغيّر الرابط فيتجاوز الكاش
PAGE = (PAGE.replace("app.css?v=__V__", "app.css?v=" + _static_ver("app.css"), 1)
            .replace("app.js?v=__V__", "app.js?v=" + _static_ver("app.js"), 1))


# ---------------------------------------------------------------- الاكتشاف التلقائي
def tcp_open(ip, port, timeout=0.8):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def classify(ip):
    try:
        community = str(SNMP.get("community") or "public")
        client = SNMPClient(ip, community, port=_as_int(SNMP.get("port", 161), 161, 1),
                            timeout=0.9, retries=0)
        vals = client.get([SYS_OIDS["descr"], SYS_OIDS["objectid"]])
        client.close()
        vendor = _detect_vendor(vals.get(SYS_OIDS["descr"]), vals.get(SYS_OIDS["objectid"]))
        if vendor == "mikrotik":
            return "mikrotik"
        if vendor == "ubiquiti":
            return "wifi"
    except (SNMPError, OSError, ValueError):
        pass
    if tcp_open(ip, 8291) or tcp_open(ip, 8728):
        return "mikrotik"
    if tcp_open(ip, 8000):
        return "hikvision"
    return "device"


def append_csv(rows):
    with CSV_LOCK:
        existed = os.path.exists(DEVICES_PATH)
        size = os.path.getsize(DEVICES_PATH) if existed else 0
        with open(DEVICES_PATH, "a", encoding="utf-8-sig", newline="") as f:
            if size == 0:
                f.write("name,ip,kind,parent,group,snmp,snmp_community,profile\n")
            else:
                with open(DEVICES_PATH, "rb") as fb:
                    fb.seek(-1, os.SEEK_END)
                    if fb.read(1) not in (b"\n", b"\r"):
                        f.write("\n")
            w = csv.writer(f, lineterminator="\n")
            for c in rows:
                w.writerow([c["name"], c["ip"], c["kind"], c["parent"], c["group"],
                            c.get("snmp", ""), c.get("snmp_community", ""),
                            c.get("profile", "auto")])


def run_discovery(live=True):
    try:
        import discover
    except ImportError as e:
        log(f"الاكتشاف غير متاح (ثبّت librouteros): {e}")
        return []
    with LOCK:
        known = [{"name": d["name"], "ip": d["ip"], "kind": d["kind"]} for d in DEVS.values()]
    data = discover.fetch(DISC)
    new = discover.candidates(data, known, DISC)[: _as_int(DISC.get("max_new_per_run", 400), 400, 1)]
    if not new:
        return []
    with ThreadPoolExecutor(max_workers=min(32, len(new))) as ex:
        kinds = list(ex.map(lambda c: classify(c["ip"]) if c["kind"] == "device" else c["kind"], new))
    for c, k in zip(new, kinds):
        c["kind"] = k
    append_csv(new)
    if live:
        with LOCK:
            for c in new:
                DEVS[c["name"]] = make_dev(c)
    return new


LAST_ROS_WIFI = {"at": 0.0}


def routeros_wifi_sync():
    """يجلب عملاء الواي فاي من راوتر MikroTik عبر RouterOS API ويحفظهم كمتصلين."""
    if not DISC_ON:
        return 0
    host = str((DISC.get("router") or {}).get("host") or "")
    with LOCK:
        ap = next((d["name"] for d in DEVS.values() if d["ip"] == host), None)
    if not ap:
        return 0
    import discover
    items = discover.fetch_wifi_clients(DISC)
    if not items:
        return 0
    names = {}
    try:
        names = discover.fetch_names(DISC)
    except Exception:
        pass
    wifi = [{"kind": "client", "mac": x["mac"], "name": "",
             "ssid": x.get("ssid") or x.get("interface") or "",
             "signal": x.get("signal"), "noise": None, "snr": None,
             "tx_rate": x.get("tx_rate"), "rx_rate": x.get("rx_rate"),
             "ccq": None, "freq": None, "band": "", "ip": "", "uptime": None,
             "tx_bytes": None, "rx_bytes": None} for x in items]
    arp = {mac: (info or {}).get("ip") for mac, info in (names or {}).items()}
    track_wifi(ap, wifi, arp, time.time())
    return len(wifi)


def discover_loop():
    time.sleep(20)
    last = 0.0
    while True:
        try:
            mins = _as_float(DISC.get("auto_minutes", 30), 30, 0)
            if DISC_ON and mins > 0 and (last == 0 or time.time() - last >= mins * 60):
                last = time.time()
                new = run_discovery()
                if new:
                    for c in new:
                        log_event(time.time(), c["name"], c["ip"], "new_device")
                    names = "، ".join(f"{c['name']} ({c['ip']})" for c in new[:10]) + (" ..." if len(new) > 10 else "")
                    notify(f"🆕 اكتُشف {len(new)} جهاز جديد وأُضيف للمراقبة\n{names}", "new_device")
        except Exception as e:
            log(f"خطأ في الاكتشاف التلقائي: {e}")
        try:
            # عملاء الواي فاي من RouterOS API كل 10 دقائق (مجاني بالكامل)
            if DISC_ON and time.time() - LAST_ROS_WIFI["at"] >= 600:
                LAST_ROS_WIFI["at"] = time.time()
                n = routeros_wifi_sync()
                if n:
                    log(f"RouterOS: حُدّث {n} عميل واي فاي")
        except Exception as e:
            log(f"تعذر جلب عملاء RouterOS: {e}")
        time.sleep(10)


def cmd_discover():
    if not DISC_ON:
        print("أكمل قسم discover.router (host/user/password) في config.yaml أولاً")
        return
    DEVS.update(load_devices())
    try:
        new = run_discovery(live=False)
    except Exception as e:
        print(f"فشل الاكتشاف: {e}")
        return
    if not new:
        print("لا أجهزة جديدة.")
        return
    print(f"أُضيف {len(new)} جهاز إلى devices.csv:")
    for c in new:
        print(f"  {c['ip']:<16} {c['name']:<28} {c['kind']:<10} خلف: {c['parent'] or '-'}   [{c['group']}]")


SCAN_PORTS = (22, 23, 53, 80, 161, 443, 445, 554, 3389, 8000, 8080, 8291, 8728, 9100)
SERVICE_NAMES = {
    22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 161: "SNMP", 443: "HTTPS",
    445: "SMB", 554: "RTSP", 3389: "RDP", 8000: "Hikvision", 8080: "HTTP-Alt",
    8291: "Winbox", 8728: "RouterOS API", 9100: "Printer",
}
GROUP_BY_KIND = {
    "router": "الراوتر", "switch": "السويتشات", "mikrotik": "السويتشات",
    "camera": "الكاميرات", "dvr": "DVR", "server": "السيرفرات",
    "printer": "الطابعات", "wifi": "الواي فاي",
}


def local_subnets():
    nets = set()
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not ip.startswith("127.") and not ip.startswith("169.254."):
                nets.add(".".join(ip.split(".")[:3]))
    except OSError:
        pass
    return sorted(nets)


def subnet_prefix(value):
    parts = str(value).strip().split(".")
    if len(parts) >= 3:
        return ".".join(parts[:3])
    return str(value).strip().rstrip(".")


def _effective_subnets():
    raw = SCAN.get("subnets") or local_subnets()
    out = []
    for item in raw:
        prefix = subnet_prefix(item)
        if _valid_subnet(prefix) and prefix not in out:
            out.append(prefix)
    return out


def check_ports(ip, ports=None):
    ports = list(ports or SCAN_PORTS)

    def one(port):
        return port, tcp_open(ip, port, 0.7)

    with ThreadPoolExecutor(max_workers=min(16, max(1, len(ports)))) as ex:
        res = list(ex.map(one, ports))
    return [{"port": p, "service": SERVICE_NAMES.get(p, "")} for p, ok in res if ok]


def _guess_kind(ports):
    if 8291 in ports or 8728 in ports:
        return "mikrotik", "MikroTik"
    if 8000 in ports or 554 in ports:
        return "camera", "CAM"
    if 9100 in ports:
        return "printer", "Printer"
    if 3389 in ports or 445 in ports or 53 in ports:
        return "server", "Server"
    return "device", "Host"


def _group_for_kind(kind):
    return GROUP_BY_KIND.get(kind, "مكتشف")


def find_network_hosts():
    """فحص كل عناوين الشبكات: ping ثم منافذ. يرجع المراقَب والجديد معاً."""
    subnets = _effective_subnets()
    local_ips = set(lan_ips())
    with LOCK:
        known = {d["ip"]: d for d in DEVS.values()}
        taken_names = set(DEVS)
        default_parent = next((d["name"] for d in DEVS.values() if d["kind"] == "router"), "")
    targets = [
        f"{n}.{i}" for n in subnets for i in range(1, 255)
        if f"{n}.{i}" not in local_ips
    ]
    with SCAN_LOCK:
        SCAN_STATE.update(total=len(targets), done=0, alive=0,
                          results=[], subnets=subnets, error="")

    alive = []
    if targets:
        with ThreadPoolExecutor(max_workers=max(1, min(WORKERS, 256))) as ex:
            futures = {ex.submit(ping, ip): ip for ip in targets}
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    ok, rtt = future.result()
                except Exception:
                    ok, rtt = False, None
                if ok:
                    alive.append((ip, rtt))
                with SCAN_LOCK:
                    SCAN_STATE["done"] += 1
                    SCAN_STATE["alive"] = len(alive)

    def probe(pair):
        ip = pair[0]
        return ip, [p for p in SCAN_PORTS if tcp_open(ip, p, 0.6)]

    port_map = {}
    if alive:
        with ThreadPoolExecutor(max_workers=min(64, max(1, len(alive)))) as ex:
            for ip, opened in ex.map(probe, alive):
                port_map[ip] = opened

    results = []
    for ip, rtt in sorted(alive, key=lambda x: [int(p) for p in x[0].split(".")]):
        ports = sorted(port_map.get(ip, []))
        existing = known.get(ip)
        if existing:
            results.append({
                "ip": ip, "name": existing["name"], "kind": existing["kind"],
                "group": existing["group"], "parent": existing["parent"],
                "rtt": rtt, "ports": ports, "known": True,
            })
            continue
        kind, prefix = _guess_kind(ports)
        a = ip.split(".")
        name = f"{prefix}-{a[2]}-{a[3]}"
        while name in taken_names:
            name += "_"
        taken_names.add(name)
        results.append({
            "ip": ip, "name": name, "kind": kind,
            "group": _group_for_kind(kind), "parent": default_parent,
            "rtt": rtt, "ports": ports, "known": False,
        })
    with SCAN_LOCK:
        SCAN_STATE["results"] = results
        SCAN_STATE["finished"] = time.time()
    return results


def start_scan_async(auto_add=False):
    with SCAN_LOCK:
        if SCAN_STATE["running"]:
            raise RuntimeError("جارٍ فحص الشبكة بالفعل")
        SCAN_STATE.update(running=True, started=time.time(), finished=0, total=0,
                          done=0, alive=0, results=[], error="",
                          subnets=_effective_subnets())
    threading.Thread(target=_scan_worker, args=(auto_add,),
                     daemon=True, name="scan").start()


def _scan_worker(auto_add=False):
    try:
        results = find_network_hosts()
        if auto_add:
            new = [r for r in results if not r.get("known") and r.get("ports")]
            added, _ = add_scan_candidates(new)
            if added:
                for x in added:
                    log_event(time.time(), x["name"], x["ip"], "new_device")
                notify(f"🆕 اكتُشف {len(added)} جهاز من فحص الشبكة وأُضيف للمراقبة\n"
                       + "، ".join(f"{x['name']} ({x['ip']})" for x in added[:10]),
                       "new_device")
    except Exception as e:
        log(f"خطأ في فحص الشبكة: {e}")
        with SCAN_LOCK:
            SCAN_STATE["error"] = str(e)
    finally:
        with SCAN_LOCK:
            SCAN_STATE["running"] = False
            SCAN_STATE["finished"] = time.time()


def add_scan_candidates(items):
    """يضيف الأجهزة المكتشفة الجديدة، ويكتشف تغيّر IP بدل تكرار الجهاز.

    يعيد (added, skipped, changes) حيث عناصر changes هي
    {"name", "old_ip", "new_ip"} للجهاز نفسه الذي تغيّر عنوانه.
    """
    added, skipped, changes = [], 0, []
    with CSV_LOCK:
        rows, fields = _read_csv_rows()
        names = {(r.get("name") or "").strip().lower() for r in rows}
        ips = {(r.get("ip") or "").strip() for r in rows}
        by_name = {(r.get("name") or "").strip().lower(): r for r in rows}
        changed_rows = False
        with LOCK:
            names |= {n.lower() for n in DEVS}
            ips |= {d["ip"] for d in DEVS.values()}
        for item in items:
            try:
                row = normalize_device(item)
            except ValueError:
                skipped += 1
                continue
            key = row["name"].lower()
            existing = by_name.get(key)
            if existing is not None and (existing.get("ip") or "").strip() != row["ip"]:
                # الجهاز نفسه بعنوان جديد: حدّث العنوان بدل إضافة نسخة مكررة
                old_ip = (existing.get("ip") or "").strip()
                changes.append({"name": row["name"], "old_ip": old_ip,
                                "new_ip": row["ip"]})
                ips.discard(old_ip)
                existing["ip"] = row["ip"]
                ips.add(row["ip"])
                changed_rows = True
                continue
            if key in names or row["ip"] in ips:
                skipped += 1
                continue
            rows.append(row)
            by_name[key] = row
            names.add(key)
            ips.add(row["ip"])
            added.append(row)
        if added or changed_rows:
            _write_csv_rows(rows, fields)
    if added:
        with LOCK:
            for row in added:
                DEVS[row["name"]] = make_dev(row)
    if changes:
        with LOCK:
            for ch in changes:
                if ch["name"] in DEVS:
                    DEVS[ch["name"]]["ip"] = ch["new_ip"]
    return added, skipped, changes


def run_scan(live=True):
    """فحص ذاتي: يرجع/يضيف الأجهزة الجديدة التي لها منافذ مفتوحة."""
    results = find_network_hosts()
    new = [r for r in results if not r.get("known") and r.get("ports")]
    skipped = sum(1 for r in results if not r.get("known") and not r.get("ports"))
    if not live:
        return new, skipped
    added, _, changes = add_scan_candidates(new)
    for ch in changes:
        log_event(time.time(), ch["name"], ch["new_ip"], "ip_change")
    return added, skipped


def scan_loop():
    time.sleep(30)
    last = 0.0
    while True:
        try:
            mins = _as_float(SCAN.get("auto_minutes", 0), 0)
            if mins > 0 and (last == 0 or time.time() - last >= mins * 60):
                last = time.time()
                with SCAN_LOCK:
                    busy = SCAN_STATE["running"]
                if not busy:
                    try:
                        start_scan_async(auto_add=True)
                    except RuntimeError:
                        pass
        except Exception as e:
            log(f"خطأ في الفحص الذاتي: {e}")
        time.sleep(15)


def cmd_scan():
    DEVS.update(load_devices())
    nets = [subnet_prefix(x) for x in (SCAN.get("subnets") or local_subnets())]
    print("الشبكات المفحوصة:", ", ".join(f"{n}.0/24" for n in nets), "(قد يستغرق دقيقة أو أكثر)")
    try:
        new, skipped = run_scan(live=False)
    except Exception as e:
        print(f"فشل الفحص: {e}")
        return
    print(f"وُجد {len(new)} جهاز جديد أُضيف إلى devices.csv (وتم تجاهل {skipped} جهاز يستجيب لـ ping فقط):")
    for c in new:
        print(f"  {c['ip']:<16} {c['name']:<22} {c['kind']:<10} [{c['group']}]")


# ---------------------------------------------------------------- الإعداد التفاعلي
def _ask(label, default=""):
    default = "" if default is None else str(default)
    suffix = f" [{default}]" if default else ""
    try:
        ans = input(f"{label}{suffix}: ").strip()
    except EOFError:
        return default
    return ans if ans else default


def _ask_yes(label, default=True):
    ans = _ask(label + " (نعم/لا)", "نعم" if default else "لا").strip().lower()
    return ans in ("", "نعم", "ن", "y", "yes", "1", "true", "أجل", "صحيح")


def _ask_ip(label, default=""):
    while True:
        value = _ask(label, default)
        if valid_ip(value):
            return value
        print("  عنوان غير صالح. مثال: 192.168.1.10")


def _valid_subnet(prefix):
    parts = str(prefix).split(".")
    return len(parts) == 3 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _yaml_str(value):
    return json.dumps(str(value), ensure_ascii=False)


def render_config(cfg):
    """يكتب config.yaml مع الشرح، بدل الاعتماد على عناوين افتراضية جاهزة."""
    cfg = _normalize_config(cfg)
    tg, d, disc, dr, scan = (cfg["telegram"], cfg["dashboard"], cfg["discover"],
                             cfg["discover"]["router"], cfg["scan"])
    dbc = cfg["database"]
    pg, bk = dbc["postgres"], dbc["backup"]
    nots = cfg["notifications"]
    chats = "[" + ", ".join(_yaml_str(x) for x in tg["chat_ids"]) + "]"
    subnets = "[" + ", ".join(_yaml_str(x) for x in scan["subnets"]) + "]"
    excludes = json.dumps(disc["exclude_interfaces"], ensure_ascii=False)
    only = json.dumps(disc["only_interfaces"], ensure_ascii=False)
    ports = json.dumps(disc["port_map"], ensure_ascii=False)
    hb = "null" if cfg["heartbeat_hour"] is None else str(cfg["heartbeat_hour"])
    token_note = cfg.get("_token_note") or "توكن البوت من BotFather (أو المتغير NABD_TELEGRAM_TOKEN)"
    lines = [
        "# إعدادات نبض — أُنشئت بواسطة: python nabd.py --setup",
        "# يمكنك تعديلها يدوياً أو إدارة الأجهزة من داخل اللوحة.",
        "# ملاحظة أمنية: لا تشارك هذا الملف؛ فقد يحتوي توكن البوت وكلمة مرور الراوتر.",
        "# الأفضل وضع التوكن في NABD_TELEGRAM_TOKEN وكلمة مرور اللوحة في NABD_DASH_PASSWORD.",
        "",
        "telegram:",
        f"  token: {_yaml_str(tg['token'])}        # {token_note}",
        f"  chat_ids: {chats}     # أرسل رسالة للبوت ثم: python nabd.py --chat-id",
        "",
        "# اختيار الإشعارات التي تُرسل إلى تيليجرام",
        "notifications:",
        f"  device_down: {str(nots['device_down']).lower()}",
        f"  device_up: {str(nots['device_up']).lower()}",
        f"  internet: {str(nots['internet']).lower()}",
        f"  new_device: {str(nots['new_device']).lower()}",
        f"  daily_report: {str(nots['daily_report']).lower()}",
        f"  port_down: {str(nots['port_down']).lower()}",
        f"  high_cpu: {str(nots['high_cpu']).lower()}",
        f"  high_mem: {str(nots['high_mem']).lower()}",
        f"  high_rtt: {str(nots['high_rtt']).lower()}",
        f"  sfp_low: {str(nots['sfp_low']).lower()}",
        f"  custom_sensor: {str(nots['custom_sensor']).lower()}",
        f"  new_client: {str(nots['new_client']).lower()}",
        "",
        f"check_interval: {cfg['check_interval']}     # فحص كل كم ثانية",
        f"fail_threshold: {cfg['fail_threshold']}      # عدد الفشل المتتالي قبل اعتبار الجهاز متوقفاً",
        f"workers: {cfg['workers']}           # عدد الفحوصات المتوازية",
        f"check_timeout_seconds: {cfg['check_timeout_seconds']}    # مهلة الفحص الواحد",
        f"events_retention_days: {cfg['events_retention_days']}   # حذف الأحداث الأقدم من هذا العدد من الأيام",
        "",
        "dashboard:",
        f"  host: {_yaml_str(d['host'])}",
        f"  port: {d['port']}",
        f"  password: {_yaml_str(d['password'])}   # فارغة = بدون كلمة مرور",
        f"  viewer_password: {_yaml_str(d['viewer_password'])}   # حساب مشاهدة فقط (اختياري)",
        f"  operator_password: {_yaml_str(d.get('operator_password') or '')}   # عمليات دون إعدادات/نسخ (اختياري)",
        f"  mfa_secret: {_yaml_str(d.get('mfa_secret') or '')}   # مفتاح TOTP للتحقق بخطوتين (اختياري)",
        f"  live_seconds: {d['live_seconds']}      # تحديث الصفحة كل كم ثانية",
        f"  auth_max_fails: {d['auth_max_fails']}   # محاولات دخول فاشلة قبل الحظر المؤقت",
        f"  auth_block_seconds: {d['auth_block_seconds']}   # مدة الحظر بالثواني",
        f"  tls_cert: {_yaml_str(d['tls_cert'])}   # مسار شهادة HTTPS (.pem)",
        f"  tls_key: {_yaml_str(d['tls_key'])}   # مسار المفتاح الخاص (.pem)",
        "",
        f"heartbeat_hour: {hb}      # ساعة التقرير اليومي (0-23)، null لإلغائه",
        "",
        "# مراقبة SNMP للسويتشات والراوترات ونقاط الوصول (v2c)",
        "snmp:",
        f"  enabled: {str(cfg['snmp']['enabled']).lower()}",
        f"  community: {_yaml_str(cfg['snmp']['community'])}   # يفضّل مجتمع قراءة فقط",
        f"  port: {cfg['snmp']['port']}",
        f"  timeout: {cfg['snmp']['timeout']}",
        f"  retries: {cfg['snmp']['retries']}",
        f"  poll_seconds: {cfg['snmp']['poll_seconds']}   # كل كم ثانية يُستعلم عن الأجهزة",
        f"  history_points: {cfg['snmp']['history_points']}   # عدد نقاط رسم الحركة في الذاكرة",
        f"  cpu_warn: {cfg['snmp']['cpu_warn']}   # نسبة CPU التي تُطلق تنبيهاً",
        f"  mem_warn: {cfg['snmp']['mem_warn']}   # نسبة الذاكرة التي تُطلق تنبيهاً",
        f"  rtt_warn: {cfg['snmp']['rtt_warn']}   # تأخير الاتصال (ms) الذي يُطلق تنبيهاً",
        f"  sfp_rx_min: {cfg['snmp']['sfp_rx_min']}   # حد إنذار ضعف استقبال SFP (dBm)",
        f"  alert_cooldown_minutes: {cfg['snmp']['alert_cooldown_minutes']}   # منع تكرار نفس التنبيه",
        "",
        "# السجل التاريخي والتقارير (SLA) — تُحفظ في قاعدة البيانات المضبوطة",
        "metrics:",
        f"  enabled: {str(cfg['metrics']['enabled']).lower()}",
        f"  sample_seconds: {cfg['metrics']['sample_seconds']}   # كل كم ثانية تُحفظ نقطة قياس لكل جهاز",
        f"  keep_days: {cfg['metrics']['keep_days']}   # مدة الاحتفاظ بالتفاصيل (أيام)",
        f"  rollup_enabled: {str(cfg['metrics']['rollup_enabled']).lower()}",
        f"  rollup_keep_days: {cfg['metrics']['rollup_keep_days']}   # مدة الاحتفاظ بالمتوسطات الساعية",
        "",
        "# قاعدة البيانات والنسخ الاحتياطي المحلي المجاني",
        "database:",
        f"  driver: {dbc['driver']}   # sqlite أو postgres — تغييره يحتاج إعادة تشغيل",
        f"  sqlite_path: {_yaml_str(dbc['sqlite_path'])}",
        "  postgres:",
        f"    host: {_yaml_str(pg['host'])}",
        f"    port: {pg['port']}",
        f"    dbname: {_yaml_str(pg['dbname'])}",
        f"    user: {_yaml_str(pg['user'])}",
        f"    password: {_yaml_str(pg['password'])}   # أو NABD_PG_PASSWORD",
        f"    sslmode: {_yaml_str(pg['sslmode'])}",
        f"    bin_dir: {_yaml_str(pg['bin_dir'])}   # مجلد pg_dump/psql (اختياري)",
        f"    watchdog: {str(pg['watchdog']).lower()}   # إعادة تشغيل PostgreSQL تلقائياً عند التوقف",
        f"    watchdog_seconds: {pg['watchdog_seconds']}   # فترة الفحص (5-600 ثانية)",
        f"    data_dir: {_yaml_str(pg['data_dir'])}   # مجلد بيانات PG (اختياري — يُكتشف تلقائياً)",
        f"    pool_size: {pg['pool_size']}   # عدد الاتصالات المُعاد استخدامها (1-64)",
        "  backup:",
        f"    enabled: {str(bk['enabled']).lower()}",
        f"    dir: {_yaml_str(bk['dir'])}   # نسبي لمجلد نبض أو مسار مطلق",
        f"    interval_hours: {bk['interval_hours']}   # نسخة تلقائية كل كم ساعة",
        f"    keep_daily: {bk['keep_daily']}   # أحدث نسخة يتم الاحتفاظ بها",
        f"    keep_weekly: {bk['keep_weekly']}   # نسخ أسبوعية إضافية",
        f"    keep_monthly: {bk['keep_monthly']}   # نسخ شهرية إضافية",
        f"    external: {_yaml_str(bk.get('external') or '')}   # مجلد خارجي (شبكة/SMB) لمزامنة النسخ",
        f"    external_keep: {bk.get('external_keep', 30)}   # عدد النسخ المحفوظة خارجياً",
        "",
        "# إشعارات Webhook (JSON) — تعمل إلى جانب تيليجرام والبريد",
        "webhook:",
        f"  enabled: {str(cfg['webhook']['enabled']).lower()}",
        f"  url: {_yaml_str(cfg['webhook']['url'])}   # مثلاً: https://hooks.example.com/nabd",
        f"  slack_url: {_yaml_str(cfg['webhook'].get('slack_url') or '')}   # Slack Incoming Webhook (اختياري)",
        f"  teams_url: {_yaml_str(cfg['webhook'].get('teams_url') or '')}   # Microsoft Teams Incoming Webhook (اختياري)",
        f"  secret: {_yaml_str(cfg['webhook']['secret'])}   # يُوقّع به الطلب HMAC-SHA256 (اختياري)",
        f"  kinds: [{', '.join(cfg['webhook']['kinds'])}]   # فارغ = كل أنواع الإشعارات",
        "",
        "# إشعارات البريد (SMTP) — تعمل إلى جانب تيليجرام",
        "email:",
        f"  enabled: {str(cfg['email']['enabled']).lower()}",
        f"  host: {_yaml_str(cfg['email']['host'])}",
        f"  port: {cfg['email']['port']}",
        f"  user: {_yaml_str(cfg['email']['user'])}",
        f"  password: {_yaml_str(cfg['email']['password'])}   # أو المتغير NABD_SMTP_PASSWORD",
        f"  from: {_yaml_str(cfg['email']['from'])}   # بريد المرسل",
        f"  to: [{', '.join(_yaml_str(x) for x in cfg['email']['to'])}]",
        f"  tls: {str(cfg['email']['tls']).lower()}   # STARTTLS عادة على المنفذ 587",
        f"  ssl: {str(cfg['email']['ssl']).lower()}   # اتصال SSL مباشر عادة على المنفذ 465",
        "",
        "# الاكتشاف التلقائي للأجهزة من الراوتر المايكروتك (اختياري)",
        "discover:",
        "  router:",
        f"    host: {_yaml_str(dr['host'])}        # عنوان راوترك — اكتبه بنفسك",
        f"    user: {_yaml_str(dr['user'])}",
        f"    password: {_yaml_str(dr['password'])}   # كلمة مرور مستخدم قراءة فقط",
        f"    port: {dr['port']}",
        f"  auto_minutes: {disc['auto_minutes']}                    # إعادة الاكتشاف كل كم دقيقة (0 = إيقاف)",
        f"  exclude_interfaces: {excludes}",
        f"  only_interfaces: {only}                 # فارغ = كل الشبكات الداخلية",
        f"  port_map: {ports}",
        f"  new_group: {_yaml_str(disc['new_group'])}                  # مجموعة الأجهزة المكتشفة",
        f"  max_new_per_run: {disc['max_new_per_run']}",
        "",
        "# الفحص الذاتي من السيرفر (بدون إعداد على الراوتر): python nabd.py --scan",
        "scan:",
        f"  subnets: {subnets}   # فارغ = يكتشف شبكات هذا الجهاز تلقائياً",
        f"  auto_minutes: {scan['auto_minutes']}        # 0 = يدوي فقط",
        "",
    ]
    return "\n".join(lines)


def cmd_setup():
    print("=" * 56)
    print(" إعداد نبض — ستدخل عناوين أجهزتك بنفسك")
    print("=" * 56)
    print("اترك أي حقل فارغاً لتخطيه. كل شيء قابل للتعديل لاحقاً من اللوحة.\n")
    local = local_subnets()

    print("— لوحة التحكم —")
    where = _ask("فتح اللوحة على (1) الشبكة  أو  (2) هذا الجهاز فقط", "1")
    host = "127.0.0.1" if where.strip() in ("2", "هذا الجهاز", "محلي") else "0.0.0.0"
    port = _ask("منفذ اللوحة", str(DASH_PORT))
    try:
        port = min(65535, max(1, int(port)))
    except (TypeError, ValueError):
        port = 8080
    pw = _ask("كلمة مرور اللوحة (فارغة = بدون كلمة مرور)", "")
    if not pw and _ask_yes("توليد كلمة مرور عشوائية تلقائياً؟", True):
        pw = secrets.token_urlsafe(12)
        print(f"  كلمة المرور: {pw}")

    print("\n— تيليجرام (اختياري) —")
    env_token = os.environ.get("NABD_TELEGRAM_TOKEN", "").strip()
    token_from_env = bool(env_token)
    if token_from_env:
        token = ""
        print("  سيُستخدم التوكن من المتغير NABD_TELEGRAM_TOKEN.")
    else:
        token = _ask("توكن بوت تيليجرام (فارغ = تعطيل الإشعارات)", "")
    chat = _ask("chat_id (فارغ = تعطيل الإشعارات)", "" if not CHATS else CHATS[0])
    chats = [chat] if chat and not chat.startswith("PUT_") else []

    print("\n— الشبكات —")
    auto_hint = ",".join(local)
    sub = _ask("شبكات الفحص الذاتي مثل 192.168.1,10.0.0 (فارغ = تلقائي)", auto_hint)
    subnets = []
    for item in re.split(r"[,،\s]+", sub):
        prefix = subnet_prefix(item)
        if not prefix:
            continue
        if _valid_subnet(prefix):
            subnets.append(prefix)
        else:
            print(f"  تجاهلت شبكة غير صالحة: {item}")

    print("\n— الراوتر والاكتشاف التلقائي (اختياري) —")
    router_ip = _ask("عنوان الراوتر (فارغ = بدون اكتشاف تلقائي)", "")
    disc_host, disc_user, disc_pw = "", "nabd", ""
    disc_port = _as_int(_DR.get("port", 8728), 8728, 1)
    disc_minutes = _as_float(DISC.get("auto_minutes", 30), 30, 0)
    if router_ip:
        if not valid_ip(router_ip):
            print("  عنوان غير صالح — تم تعطيل الاكتشاف التلقائي.")
            router_ip = ""
        else:
            disc_host = router_ip
            disc_user = _ask("مستخدم الراوتر (قراءة فقط)", str(_DR.get("user") or "nabd"))
            disc_pw = _ask("كلمة مرور مستخدم الراوتر", "")
            if not disc_pw:
                print("  بدون كلمة مرور لن يعمل الاكتشاف التلقائي.")
            disc_port = _as_int(_ask("منفذ API الراوتر", str(disc_port)), 8728, 1)
            disc_minutes = _as_float(_ask("إعادة الاكتشاف كل كم دقيقة (0 = إيقاف)", "30"), 30, 0)

    print("\n— أجهزة المراقبة —")
    rows = []
    existing_rows, existing_fields = _read_csv_rows()
    if existing_rows:
        print(f"لديك {len(existing_rows)} جهاز محفوظ حالياً.")
        if _ask_yes("الاحتفاظ بها وإضافة عناوين جديدة؟", True):
            for r in existing_rows:
                if valid_ip(str(r.get("ip") or "")):
                    rows.append(r)
        else:
            print("  ستبدأ بقائمة جديدة، وستُحفظ نسخة احتياطية من القديمة.")
    print("أدخل الأجهزة واحداً واحداً. اترك الاسم فارغاً للانتهاء.")
    while True:
        while True:
            name = _ask(f"اسم الجهاز {len(rows) + 1}")
            if not name:
                break
            if any((r.get("name") or "").strip().lower() == name.lower() for r in rows):
                print("  الاسم مستخدم، اختر اسماً آخر.")
                continue
            break
        if not name:
            break
        ip = _ask_ip("عنوان IP")
        if any((r.get("ip") or "").strip() == ip for r in rows):
            print("  هذا العنوان مضاف مسبقاً — تم تجاهل الجهاز.")
        else:
            kinds = "router, internet, isp, switch, dvr, camera, server, wifi, device"
            kind = _ask(f"النوع ({kinds})", "device").lower()
            default_parent = next((r["name"] for r in rows
                                   if (r.get("kind") or "").lower() == "router"), "")
            parent = _ask("يتبع أي جهاز؟ (اختياري)", default_parent)
            group = _ask("المجموعة", "عام")
            rows.append({"name": name, "ip": ip, "kind": kind or "device",
                         "parent": parent, "group": group or "عام"})
            print(f"  أُضيف: {name} ({ip})")
        if not _ask_yes("إضافة جهاز آخر؟", True):
            break

    if not rows:
        print("\nلم تُدخل أي جهاز. لم أغيّر أي ملف.")
        return

    with CFG_LOCK:
        cur_snmp = copy.deepcopy(CFG.get("snmp") or {})
        cur_email = copy.deepcopy(CFG.get("email") or {})
        cur_notif = copy.deepcopy(CFG.get("notifications") or {})
        cur_metrics = copy.deepcopy(CFG.get("metrics") or {})
        cur_webhook = copy.deepcopy(CFG.get("webhook") or {})
    new_cfg = {
        "telegram": {"token": token, "chat_ids": chats},
        "_token_note": ("يُقرأ من NABD_TELEGRAM_TOKEN" if token_from_env
                        else "توكن البوت من BotFather (أو المتغير NABD_TELEGRAM_TOKEN)"),
        "notifications": {k: bool(cur_notif.get(k, True)) for k in NOTIF_KEYS},
        "check_interval": INTERVAL,
        "fail_threshold": THRESH,
        "workers": WORKERS,
        "events_retention_days": EVENTS_KEEP_DAYS,
        "dashboard": {"host": host, "port": port, "password": pw, "live_seconds": LIVE_SECONDS,
                      "viewer_password": str((CFG.get("dashboard") or {}).get("viewer_password") or ""),
                      "tls_cert": str((CFG.get("dashboard") or {}).get("tls_cert") or ""),
                      "tls_key": str((CFG.get("dashboard") or {}).get("tls_key") or "")},
        "heartbeat_hour": HB_HOUR,
        "snmp": cur_snmp,
        "email": cur_email,
        "metrics": cur_metrics,
        "webhook": cur_webhook,
        "discover": {
            "router": {"host": disc_host, "user": disc_user, "password": disc_pw, "port": disc_port},
            "auto_minutes": disc_minutes,
            "exclude_interfaces": DISC.get("exclude_interfaces") or [],
            "only_interfaces": DISC.get("only_interfaces") or [],
            "port_map": DISC.get("port_map") or {},
            "new_group": DISC.get("new_group") or "مكتشف",
            "max_new_per_run": _as_int(DISC.get("max_new_per_run", 400), 400, 1),
        },
        "scan": {"subnets": subnets, "auto_minutes": _as_float(SCAN.get("auto_minutes", 0), 0)},
    }

    b1, b2 = _backup(CONFIG_PATH), _backup(DEVICES_PATH)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(render_config(new_cfg))
    os.replace(tmp, CONFIG_PATH)

    fields = []
    for r in rows:
        for k in r:
            if k not in fields:
                fields.append(k)
    for need in existing_fields:
        if need not in fields:
            fields.append(need)
    with CSV_LOCK:
        _write_csv_rows(rows, fields)

    print("\nتم الحفظ بنجاح:")
    print(f"  {CONFIG_PATH}")
    print(f"  {DEVICES_PATH} ({len(rows)} جهاز)")
    for b in (b1, b2):
        if b:
            print(f"  نسخة احتياطية: {b}")
    print("\nشغّل الآن:  python nabd.py")
    print("ثم افتح اللوحة وأضف/عدّل الأجهزة من زر «＋ إضافة جهاز».")


# ---------------------------------------------------------------- الأوامر
def cmd_chat_id():
    if not TOKEN_OK:
        print("ضع توكن البوت في config.yaml أو في المتغير NABD_TELEGRAM_TOKEN أولاً")
        return
    print("أرسل أي رسالة للبوت (أو في المجموعة بعد إضافته) ثم شغّل هذا الأمر.")
    try:
        r = requests.get(f"https://api.telegram.org/bot{TOKEN}/getUpdates", timeout=20).json()
    except Exception as e:
        print(f"تعذر الاتصال بتيليجرام: {e}")
        return
    seen = {}
    for u in r.get("result", []):
        m = u.get("message") or u.get("channel_post") or u.get("my_chat_member") or {}
        c = m.get("chat")
        if c:
            seen[c["id"]] = c.get("title") or c.get("username") or c.get("first_name") or ""
    if not seen:
        print("لم أجد رسائل. أرسل رسالة للبوت وأعد المحاولة.")
    for cid, title in seen.items():
        print(f"chat_id: {cid}   ({title})")


def cmd_test():
    if not TG_ON:
        print("أكمل token و chat_ids في config.yaml (أو استخدم NABD_TELEGRAM_TOKEN)")
        return
    for c in CHATS:
        result = tg_send(c, f"💓 نبض: رسالة تجريبية ناجحة\nالوقت: {now_str()}")
        if result == "ok":
            print(c, "تم")
        elif result == "drop":
            print(c, "فشل: المحادثة غير صالحة أو البوت محظور")
        else:
            print(c, "فشل: تعذر الاتصال بتيليجرام")


def cmd_check():
    print(f"نبض {VERSION} — فحص الإعدادات")
    print(f"  المجلد: {BASE}")
    print(f"  config.yaml: {'موجود' if os.path.exists(CONFIG_PATH) else 'مفقود'}")
    devs = load_devices()
    print(f"  devices.csv: {len(devs)} جهاز")
    print(f"  فترة الفحص: {INTERVAL} ثانية | حد الفشل: {THRESH} | العمال: {WORKERS}")
    print(f"  مهلة الفحص: {PROBE_TIMEOUT} ثانية | تفاصيل القياسات: {METRICS_KEEP_DAYS} يوم")
    print(f"  الاحتفاظ بالأحداث: {EVENTS_KEEP_DAYS} يوم")
    print(f"  تيليجرام: {'مفعّل (' + str(len(CHATS)) + ' محادثة)' if TG_ON else 'غير مفعّل'}")
    print(f"  كلمة مرور اللوحة: {'مفعّلة' if DASH_PW else 'غير مفعّلة (تحذير)'}")
    print(f"  الاكتشاف من الراوتر: {'مفعّل' if DISC_ON else 'غير مفعّل'}")
    print(f"  SNMP: {'مفعّل' if SNMP_ON else 'غير مفعّل'} | المجتمع: {SNMP.get('community', 'public')} | "
          f"كل {SNMP.get('poll_seconds', 60)} ثانية")
    print(f"  البريد: {'مفعّل' if email_ready() else 'غير مفعّل'}")
    snmp_devs = [d for d in devs.values() if (d.get("snmp") or "auto").lower() != "off"]
    if snmp_devs:
        print(f"  أجهزة ستُستعلم عبر SNMP: {len(snmp_devs)}")
    local = local_subnets()
    print(f"  شبكات هذا السيرفر: {', '.join(n + '.0/24' for n in local) or 'غير معروفة'}")
    outside = [d for d in devs.values()
               if local and ".".join(d["ip"].split(".")[:3]) not in local]
    if outside:
        print(f"  تحذير: {len(outside)} جهاز خارج شبكات هذا السيرفر — شغّل نبض داخل الشبكة المراقبة.")
    missing = sorted({d["parent"] for d in devs.values()
                      if d["parent"] and d["parent"] not in devs})
    if missing:
        print("  تحذير: جهاز يتبع جهازاً غير موجود: " + "، ".join(missing))
    by_ip = {}
    for d in devs.values():
        by_ip.setdefault(d["ip"], []).append(d["name"])
    dupes = [names for names in by_ip.values() if len(names) > 1]
    for names in dupes:
        print("  تحذير: عنوان مكرر: " + "، ".join(names))
    try:
        init_db()
        db_exec("SELECT 1")
        print("  قاعدة البيانات: تعمل")
    except Exception as e:
        print(f"  قاعدة البيانات: خطأ — {e}")
    checks = (("الراوتر", next((d["ip"] for d in devs.values() if d["kind"] == "router"), None)),
              ("الإنترنت", next((d["ip"] for d in devs.values() if d["kind"] == "internet"), None)))
    checks = [(label, ip) for label, ip in checks if ip]
    if checks:
        results = ProbeScheduler(PingProbe(timeout=PROBE_TIMEOUT),
                                 timeout=PROBE_TIMEOUT).run(as_targets(checks))
        for (label, ip), (_name, result) in zip(checks, results):
            print(f"  فحص {label} ({ip}): " +
                  (f"يعمل ({result.latency_ms:.0f} ms)" if result.ok
                   else f"لا يستجيب ({result.error or 'فشل'} )"))
    print(f"  عناوين هذا السيرفر: {', '.join(lan_ips()) or 'غير معروفة'}")
    print("إذا كانت أجهزة الشبكة لا تستجيب بينما الراوتر يعمل، تأكد أن نبض يعمل على جهاز داخل نفس الشبكة.")


# ---------------------------------------------------------------- مراقب قاعدة البيانات
def db_watchdog_loop():
    """يفحص PostgreSQL دورياً ويعيد تشغيله إذا توقف أثناء عمل نبض."""
    time.sleep(10)
    while True:
        try:
            if DBM.watchdog["enabled"] and DBM.driver == "postgres":
                DBM.ensure_postgres()
                DBM.ensure_schema()
        except Exception as e:
            log(f"مراقب قاعدة البيانات: {e}")
        time.sleep(max(5, DBM.watchdog["interval"]))


# ---------------------------------------------------------------- التشغيل
def cmd_db_health():
    """تقرير صحة قاعدة البيانات من سطر الأوامر: python nabd.py --db-health"""
    h = DBM.health_report()
    state = {"good": "ممتازة", "warning": "تحتاج انتباهاً",
             "critical": "حرجة"}.get(h["state"], h["state"])
    pool = h["pool"] or {}
    wd = h["watchdog"] or {}
    bk = h["backups"] or {}
    print("🩺 تقرير صحة قاعدة بيانات نبض")
    print("  الحالة: " + state)
    print("  المحرك: " + ("PostgreSQL" if h["driver"] == "postgres" else "SQLite"))
    print("  الاتصال: " + ("متصل" if h["connected"] else "غير متصل — " + h["error"]))
    print("  زمن الاستجابة: " + ("—" if h["latency_ms"] is None
                                  else str(h["latency_ms"]) + " مللي ثانية"))
    print("  الإصدار: " + (h["version"] or "—"))
    print("  المسار: " + (h["path"] or "—"))
    print("  الحجم: " + str(h["size_bytes"]) + " بايت")
    print("  التجمع: خامل " + str(pool.get("idle", 0)) + " / " + str(pool.get("max", 0)) +
          " · أُنشئ " + str(pool.get("created", 0)) +
          " · أُعيد استخدام " + str(pool.get("reused", 0)))
    print("  المراقبة: " + ("مفعّلة · إعادة تشغيل " + str(wd.get("restarts", 0))
                            if wd.get("enabled") else "متوقفة"))
    print("  النسخ: " + str(bk.get("count", 0)) + " · أحدثها قبل " +
          ("—" if bk.get("age_hours") is None else str(bk["age_hours"]) + " ساعة"))
    if h["postgres"]:
        print("  PostgreSQL: " + ", ".join(f"{k}={v}" for k, v in h["postgres"].items()))
    if h["recommendations"]:
        print("  التوصيات:")
        for r in h["recommendations"]:
            print("   • " + r)
    else:
        print("  التوصيات: لا توجد ملاحظات — كل شيء يعمل بشكل طبيعي.")
    return 0 if h["ok"] else 1


def _serve_web_once():
    """تشغيل خادم الويب دون معرفة بقية الخدمات."""
    if TLS_CERT and TLS_KEY:
        # waitress لا يدعم TLS، فنستعمل خادم werkzeug متعدد المسارات عند تفعيل HTTPS
        from werkzeug.serving import run_simple
        run_simple(DASH_HOST, DASH_PORT, app, threaded=True, use_reloader=False,
                   ssl_context=(TLS_CERT, TLS_KEY))
        return
    try:
        from waitress import serve
    except ImportError:
        app.run(host=DASH_HOST, port=DASH_PORT, threaded=True, use_reloader=False)
    else:
        serve(app, host=DASH_HOST, port=DASH_PORT, threads=12)


def web_supervisor():
    """يعيد تشغيل اللوحة عند خطأ غير متوقع دون إيقاف Collector والتنبيهات."""
    restarts = 0
    while True:
        try:
            _serve_web_once()
            return
        except OSError as e:  # منفذ مشغول أو عنوان غير صالح — لا داعي لإعادة المحاولة
            log(f"تعذر تشغيل اللوحة على المنفذ {DASH_PORT}: {e}")
            return
        except Exception as e:
            restarts += 1
            log(f"خطأ غير متوقع في اللوحة ({restarts}): {e} — إعادة التشغيل")
            if restarts >= 10:
                log("تجاوزت عدد محاولات إعادة تشغيل اللوحة؛ أوقف الخدمة ريثما يُراجع السجل.")
                return
            time.sleep(2)


def _security_warnings():
    """تحذيرات إعدادات غير آمنة — تُطبع عند بدء التشغيل فقط."""
    try:
        pg = DBM.pg or {}
        host = str(pg.get("host") or "").strip()
        sslmode = str(pg.get("sslmode") or "").strip().lower()
        external = host and host not in ("127.0.0.1", "localhost", "::1", "db")
        if DBM.driver == "postgres" and external and sslmode in ("", "disable"):
            log("تحذير أمني: PostgreSQL على خادم خارجي بلا تشفير (sslmode=disable). "
                "استخدم require أو verify-full في الإنتاج.")
        community = str((SNMP or {}).get("community") or "").strip()
        if community == "public":
            log("تحذير أمني: SNMP community = public. استخدم مجتمعاً خاصاً للقراءة فقط "
                "أو SNMPv3 إن كان جهازك يدعمه.")
    except Exception as e:
        log(f"تعذر فحص تحذيرات الأمان: {e}")


def main():
    if "--setup" in sys.argv:
        return cmd_setup()
    if "--chat-id" in sys.argv:
        return cmd_chat_id()
    if "--test" in sys.argv:
        return cmd_test()
    if "--check" in sys.argv:
        return cmd_check()
    if "--db-health" in sys.argv:
        return cmd_db_health()
    if "--discover" in sys.argv:
        return cmd_discover()
    if "--scan" in sys.argv:
        return cmd_scan()

    DBM.on_event = log
    init_db()
    DEVS.update(load_devices())
    if not DEVS:
        log("لا توجد أجهزة بعد — أضفها من اللوحة بزر «＋ إضافة جهاز».")
        if not os.path.exists(DEVICES_PATH):
            try:
                _write_csv_rows([], list(CSV_FIELDS))
            except OSError as e:
                log(f"تعذر إنشاء devices.csv: {e}")

    if not TG_ON:
        log("تنبيه: تيليجرام غير مفعّل (أكمل config.yaml). الإشعارات ستظهر في هذه النافذة فقط.")
    if not DASH_PW and DASH_HOST in ("0.0.0.0", "::"):
        log("تحذير: لوحة التحكم مفتوحة لكل من يصل للشبكة بدون كلمة مرور. عيّن dashboard.password.")
    _security_warnings()

    threading.Thread(target=db_watchdog_loop, daemon=True, name="db-watchdog").start()
    threading.Thread(target=tg_worker, daemon=True, name="telegram").start()
    threading.Thread(target=email_worker, daemon=True, name="email").start()
    threading.Thread(target=webhook_worker, daemon=True, name="webhook").start()
    threading.Thread(target=monitor_loop, daemon=True, name="monitor").start()
    threading.Thread(target=discover_loop, daemon=True, name="discover").start()
    threading.Thread(target=scan_loop, daemon=True, name="scan").start()
    threading.Thread(target=snmp_loop, daemon=True, name="snmp").start()
    notify(f"🚀 بدأ نبض العمل — يراقب {len(DEVS)} جهاز\nالوقت: {now_str()}")

    scheme = "https" if (TLS_CERT and TLS_KEY) else "http"
    log(f"لوحة التحكم: {scheme}://localhost:{DASH_PORT}")
    for ip in lan_ips():
        log(f"              {scheme}://{ip}:{DASH_PORT}")
    web = threading.Thread(target=web_supervisor, daemon=False, name="web")
    web.start()
    while web.is_alive():
        try:
            web.join(1)
        except KeyboardInterrupt:
            break


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nتم إيقاف نبض.")
