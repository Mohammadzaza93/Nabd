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
import difflib
import hashlib
import hmac
import ipaddress
import json
import os
import random
from pathlib import Path
import platform
import queue
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
import base64
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse

import requests
import yaml
from flask import Response, g, jsonify, redirect, request

try:
    from snmp import SNMPClient, SNMPError, SNMPTimeout, to_int
    from db import Database
    from backend.api.status import collector_payload
    from web.pages import PAGE
    from backend.app import create_app
    from backend.config import (
        NOTIF_KEYS,
        _as_float,
        _as_int,
        _as_range,
        _load_cfg,
        _normalize_config,
    )
    from backend.core.alerts import FailureTracker
    from backend.core.diagnosis import diagnose, root_cause
    from backend.core.problems import build_problems
    from backend.core import auth, passwords
    from backend.runtime import AppRuntime
    from backend.services.notifications import NotificationService
    from backend.i18n import language_from_config, translate as _translate
    from web import pwa as _pwa
    from backend.services.outbox import NotificationOutbox
    from backend.services.alerts import AlertService
    from backend.services.device_store import DeviceStore, normalize_device as _normalize_device
    from backend.storage.retention import RetentionPolicy
    from backend.storage.time_series import SampleStore
    from collector.publisher import ResultPublisher
    from collector.probes.ping import PingProbe
    from collector.scheduler import ProbeScheduler, as_targets
except ImportError:  # تشغيل nabd.py من مجلد آخر
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from snmp import SNMPClient, SNMPError, SNMPTimeout, to_int
    from db import Database
    from backend.api.status import collector_payload
    from web.pages import PAGE
    from backend.app import create_app
    from backend.config import (
        NOTIF_KEYS,
        _as_float,
        _as_int,
        _as_range,
        _load_cfg,
        _normalize_config,
    )
    from backend.core.alerts import FailureTracker
    from backend.core.diagnosis import diagnose, root_cause
    from backend.core.problems import build_problems
    from backend.core import auth, passwords
    from backend.runtime import AppRuntime
    from backend.services.notifications import NotificationService
    from backend.i18n import language_from_config, translate as _translate
    from web import pwa as _pwa
    from backend.services.outbox import NotificationOutbox
    from backend.services.alerts import AlertService
    from backend.services.device_store import DeviceStore, normalize_device as _normalize_device
    from backend.storage.retention import RetentionPolicy
    from backend.storage.time_series import SampleStore
    from collector.publisher import ResultPublisher
    from collector.probes.ping import PingProbe
    from collector.scheduler import ProbeScheduler, as_targets

from backend.domain.device_config import (
    dev_settings as _device_settings,
    make_dev as _make_device,
    parse_sensors as _parse_device_sensors,
)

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
SECURITY_STATE = {"last": 0.0, "conflicts": {}, "new_macs": {}, "findings": []}


def _fail(msg):
    print(f"خطأ: {msg}", flush=True)
    sys.exit(1)


# ---------------------------------------------------------------- الحالة
# تُهيّأ الإعدادات وقاعدة البيانات وكائنات التشغيل مرة واحدة عبر bootstrap()
# بدل قراءتها وفتحها وقت الاستيراد. هذا يجعل ``import nabd`` بلا آثار جانبية.
_STATE_READY = False


def _discover_missing():
    """قائمة الحقول الناقصة في discover.router، بدون كشف أي قيم سرية."""
    missing = []
    if not str(_DR.get("host") or "").strip():
        missing.append("host")
    if not str(_DR.get("user") or "").strip():
        missing.append("user")
    password = str(_DR.get("password") or "").strip()
    if not password:
        missing.append("password")
    elif password.startswith("PUT_"):
        missing.append("PUT_placeholder")
    return missing


def _is_loopback_host(host):
    """هل عنوان الاستماع محلي فقط؟ أي اسم غير localhost يُعامل كخارجي."""
    normalized = str(host or "").strip().lower().strip("[]")
    if normalized in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _validate_dashboard_binding(host, password):
    """يرفض تعريض اللوحة للشبكة إذا لم تُضبط كلمة مرور المدير.

    أي ربط غير loopback (0.0.0.0 أو IP شبكة محددة أو اسم مضيف) بلا كلمة
    مرور يعني أن أي من يصل إلى المنفذ يصبح مديراً، لذا يُرفض عند الإقلاع
    وعند حفظ الإعدادات. الربط المحلي وحده يبقى مسموحاً بلا كلمة مرور
    (مثلاً خلف وكيل عكسي يضيف مصادقته الخاصة على نفس الجهاز).
    """
    if not _is_loopback_host(host) and not str(password or "").strip():
        raise RuntimeError(
            "رفض تشغيل لوحة التحكم على عنوان خارجي دون dashboard.password"
        )


def _init_state():
    """تُهيّئ الحالة المشتركة مرة واحدة فقط، وتُستدعى من bootstrap()."""
    global _STATE_READY
    if _STATE_READY:
        return

    global AUTH_BLOCK_SECONDS, AUTH_FAILS, AUTH_FAIL_LOCK, AUTH_MAX_FAILS, AUTH_WINDOW_SECONDS, CFG, CFG_LOCK, CHATS
    global COLLECTOR_PUBLISHER, COLLECTOR_SERVICE, DASH, DASH_HOST, DASH_PORT, DASH_PW, DBM, DISC
    global DISCOVER_LOCK, DISC_ON, EMAIL, EMAILQ, EMAIL_MAX_QUEUE, ESCALATION_POLICIES, ESCALATION_STATE, ESC_LOCK
    global EVENTS_KEEP_DAYS, HB_HOUR, HOOKQ, HOOK_MAX_QUEUE, INTERVAL, LAST_SAMPLE, LIVE_SECONDS, MAINT_LOCK
    global METRICS, METRICS_KEEP_DAYS, METRICS_ON, METRICS_ROLLUP_KEEP_DAYS, METRICS_ROLLUP_ON, METRICS_STEP, MFA_SECRET, NOTIF
    global NOTIF_TEMPLATES, OPERATOR_PW, PING_INTERVAL, PING_SAMPLES, PING_TIMEOUT, PING_TRACKER, PROBE_DNS, PROBE_HTTP
    global PROBE_PING, PROBE_TCP, PROBE_TIMEOUT, RETENTION, RUNTIME, SAMPLE_STORE, SCAN
    global SCAN_LOCK, SCAN_STATE, SESSIONS, SNMP, SNMP_ALERTS, SNMP_HISTORY, SNMP_KINDS, SNMP_LOCK
    global SNMP_ON, SNMP_POLL_LOCK, SNMP_POLL_STATE, SNMP_PREV, SNMP_STATE, TG, TG_ON, THRESH
    global THRESHOLDS_DEFAULTS, TLS_CERT, TLS_KEY, TOKEN, TOKEN_OK, VIEWER_PW, WEBHOOK, WEBHOOK_RETRY_BASE_DELAY
    global WEBHOOK_RETRY_MAX, WORKERS, _DR, _V3, _env, _key, BASIC_AUTH_ENABLED
    CFG = _load_cfg(CONFIG_PATH, _fail)
    _pwa.set_language_provider(lambda: language_from_config(CFG))
    dashboard = CFG.get("dashboard") or {}
    dashboard_password = (os.environ.get("NABD_DASH_PASSWORD_HASH", "")
                          or os.environ.get("NABD_DASH_PASSWORD", "")
                          or str(dashboard.get("password") or ""))
    _validate_dashboard_binding(dashboard.get("host") or "127.0.0.1",
                                dashboard_password)
    DBM = Database(BASE, CFG.get("database") or {})
    SAMPLE_STORE = SampleStore(DBM)
    COLLECTOR_PUBLISHER = ResultPublisher()
    COLLECTOR_PUBLISHER.start()
    COLLECTOR_SERVICE = None
    PING_TRACKER = None


    TG = CFG.get("telegram") or {}
    TOKEN = os.environ.get("NABD_TELEGRAM_TOKEN", "").strip() or str(TG.get("token") or "").strip()
    CHATS = [str(c).strip() for c in (TG.get("chat_ids") or []) if str(c).strip()]
    TOKEN_OK = bool(TOKEN) and not TOKEN.startswith("PUT_")
    TG_ON = TOKEN_OK and bool(CHATS) and not any(c.startswith("PUT_") for c in CHATS)

    INTERVAL = _as_int(CFG.get("check_interval", 10), 10, 2)
    THRESH = _as_int(CFG.get("fail_threshold", 3), 3, 1)
    WORKERS = _as_int(CFG.get("workers", 100), 100, 1)
    PROBE_TIMEOUT = _as_range(CFG.get("check_timeout_seconds", 3), 3, 0.5, 30)
    PING_TRACKER = FailureTracker(THRESH, DBM)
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

    # Default thresholds per device type (can be overridden via config snmp.threshold_templates)
    _snmp_tpl = (CFG.get("snmp") or {}).get("threshold_templates") or {}
    THRESHOLDS_DEFAULTS = {
        "server": dict(_snmp_tpl.get("server") or {"cpu_warn": 85, "mem_warn": 85, "rtt_warn": 200.0, "sfp_rx_min": -20.0}),
        "switch": dict(_snmp_tpl.get("switch") or {"cpu_warn": 80, "mem_warn": 80, "rtt_warn": 100.0, "sfp_rx_min": -20.0}),
        "ap": dict(_snmp_tpl.get("ap") or {"cpu_warn": 75, "mem_warn": 75, "rtt_warn": 50.0, "sfp_rx_min": -20.0}),
        "router": dict(_snmp_tpl.get("router") or {"cpu_warn": 80, "mem_warn": 80, "rtt_warn": 100.0, "sfp_rx_min": -20.0}),
        "default": {"cpu_warn": (CFG.get("snmp") or {}).get("cpu_warn", 85), "mem_warn": (CFG.get("snmp") or {}).get("mem_warn", 85), "rtt_warn": (CFG.get("snmp") or {}).get("rtt_warn", 200.0), "sfp_rx_min": (CFG.get("snmp") or {}).get("sfp_rx_min", -20.0)},
    }

    DASH = CFG.get("dashboard") or {}
    DASH_PW = (os.environ.get("NABD_DASH_PASSWORD_HASH", "")
               or os.environ.get("NABD_DASH_PASSWORD", "")
               or str(DASH.get("password") or ""))
    VIEWER_PW = (os.environ.get("NABD_VIEWER_PASSWORD_HASH", "")
                 or os.environ.get("NABD_VIEWER_PASSWORD", "")
                 or str(DASH.get("viewer_password") or ""))
    OPERATOR_PW = (os.environ.get("NABD_OPERATOR_PASSWORD_HASH", "")
                   or os.environ.get("NABD_OPERATOR_PASSWORD", "")
                   or str(DASH.get("operator_password") or ""))
    MFA_SECRET = os.environ.get("NABD_MFA_SECRET", "") or str(DASH.get("mfa_secret") or "")
    BASIC_AUTH_ENABLED = bool(DASH.get("basic_auth_enabled", True))
    SESSIONS = None  # bound to RUNTIME.sessions below
    TLS_CERT = os.environ.get("NABD_TLS_CERT", "") or str(DASH.get("tls_cert") or "")
    TLS_KEY = os.environ.get("NABD_TLS_KEY", "") or str(DASH.get("tls_key") or "")
    DASH_HOST = str(DASH.get("host") or "127.0.0.1")
    DASH_PORT = _as_int(DASH.get("port", 8080), 8080, 1)
    LIVE_SECONDS = _as_int(DASH.get("live_seconds", 5), 5, 2)
    # حماية اللوحة من تخمين كلمة المرور: حظر مؤقت لكل عنوان IP بعد محاولات فاشلة
    AUTH_MAX_FAILS = _as_int(DASH.get("auth_max_fails", 6), 6, 3)
    AUTH_BLOCK_SECONDS = _as_int(DASH.get("auth_block_seconds", 300), 300, 30)
    AUTH_WINDOW_SECONDS = 600
    AUTH_FAILS = None          # bound to RUNTIME.auth_fails below
    AUTH_FAIL_LOCK = None      # bound to RUNTIME.auth_fail_lock below

    DISC = CFG.get("discover") or {}
    SCAN = CFG.get("scan") or {}
    _DR = DISC.get("router") or {}


    DISC_ON = not _discover_missing()

    # NOTIF_KEYS معرّف في backend.config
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
    ESC_LOCK = None  # bound to RUNTIME.escalation_lock below

    # Webhook retry queue configuration
    WEBHOOK_RETRY_MAX = 3
    WEBHOOK_RETRY_BASE_DELAY = 30  # seconds
    CFG_LOCK = None       # bound to RUNTIME.cfg_lock below
    DISCOVER_LOCK = None  # bound to RUNTIME.discover_lock below
    SCAN_LOCK = None      # bound to RUNTIME.scan_lock below
    SCAN_STATE = None     # bound to RUNTIME.scan_state below

    # ---------------------------------------------------------------- حالة SNMP
    SNMP = dict(CFG.get("snmp") or {})
    _V3 = dict(SNMP.get("v3") or {})
    for _env, _key in (("NABD_SNMP_V3_USER", "user"),
                       ("NABD_SNMP_V3_AUTH_PASSWORD", "auth_password"),
                       ("NABD_SNMP_V3_PRIV_PASSWORD", "priv_password")):
        if os.environ.get(_env):
            _V3[_key] = os.environ[_env]
    SNMP["v3"] = _V3
    SNMP_ON = bool(SNMP.get("enabled", True))
    EMAIL = dict(CFG.get("email") or {})
    # حالة SNMP + locks/queues/auth انتقلت إلى AppRuntime (single source of truth).
    RUNTIME = AppRuntime(BASE, CFG)
    # Bind already-created core objects into runtime.
    RUNTIME.db = DBM
    RUNTIME.sample_store = SAMPLE_STORE
    RUNTIME.collector_publisher = COLLECTOR_PUBLISHER
    RUNTIME.ping_tracker = PING_TRACKER
    RUNTIME.bind_core_state(cfg=CFG, devs=DEVS, escalation_state=ESCALATION_STATE,
                            notif=NOTIF, escalation_policies=ESCALATION_POLICIES,
                            notif_templates=NOTIF_TEMPLATES,
                            lock=LOCK, csv_lock=CSV_LOCK, last_cycle=LAST_CYCLE,
                            outq=OUTQ, status_cond=STATUS_COND, incident_lock=INCIDENT_LOCK,
                            net=NET, maint_sched_done=MAINT_SCHED_DONE,
                            mfa_pending=MFA_PENDING, token_roles=TOKEN_ROLES,
                            last_ros_wifi=LAST_ROS_WIFI)
    DEVICE_STORE.bind_state(
        lock=LOCK, csv_lock=CSV_LOCK, devs=DEVS, make_dev=make_dev,
        normalize=normalize_device, dev_settings=dev_settings,
        close_incidents=close_incidents, db_exec=db_exec, runtime=RUNTIME,
        ping_tracker_get=lambda: PING_TRACKER,
    )

    # Backward-compatible aliases for existing tests/plugins; state is owned by RUNTIME.
    SNMP_LOCK = RUNTIME.snmp_lock
    SNMP_POLL_LOCK = RUNTIME.snmp_poll_lock
    SNMP_STATE = RUNTIME.snmp_state
    SNMP_HISTORY = RUNTIME.snmp_history
    SNMP_PREV = RUNTIME.snmp_prev
    SNMP_ALERTS = RUNTIME.snmp_alerts
    SNMP_POLL_STATE = RUNTIME.snmp_poll_state
    SNMP_KINDS = {"router", "switch", "mikrotik", "routeros", "wifi", "ap", "ubiquiti",
                  "ubnt", "wireless", "sfp"}
    # Rebind shared state globals to RUNTIME-owned instances (batch 1+2 AppRuntime coupling reduction).
    SESSIONS = RUNTIME.sessions
    AUTH_FAILS = RUNTIME.auth_fails
    AUTH_FAIL_LOCK = RUNTIME.auth_fail_lock
    CFG_LOCK = RUNTIME.cfg_lock
    ESC_LOCK = RUNTIME.escalation_lock
    DISCOVER_LOCK = RUNTIME.discover_lock
    SCAN_LOCK = RUNTIME.scan_lock
    SCAN_STATE = RUNTIME.scan_state
    MAINT_LOCK = RUNTIME.maintenance_lock
    EMAILQ = RUNTIME.email_queue
    HOOKQ = RUNTIME.webhook_queue
    ESCALATION_STATE = RUNTIME.escalation_state
    NOTIF = RUNTIME.notif
    ESCALATION_POLICIES = RUNTIME.escalation_policies
    NOTIF_TEMPLATES = RUNTIME.notif_templates
    EMAIL_MAX_QUEUE = 200
    WEBHOOK = dict(CFG.get("webhook") or {})
    HOOK_MAX_QUEUE = 200
    SMS = dict(CFG.get("sms") or {})
    SMSQ = RUNTIME.sms_queue
    SMS_MAX_QUEUE = 200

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
    MAINT_LOCK = RUNTIME.maintenance_lock
    global SECURITY_STATE
    SECURITY_STATE = {"last": 0.0, "conflicts": {}, "new_macs": {}, "findings": []}
    _sync_runtime_scalars()

    # خدمة الإشعارات: منطق النقل في backend/services/notifications.py،
    # وتُحقن الإعدادات المتغيّرة كـ getters لتبقى قابلة لإعادة الربط.
    global WEBPUSH
    from backend.services.webpush import WebPushService
    WEBPUSH = WebPushService(os.path.join(BASE, "webpush.json"), log=log)
    global NOTIFICATIONS, notify, tg_send, tg_worker, email_send, email_worker
    global webhook_send, chat_send, webhook_worker, sms_send, sms_worker, sms_ready, email_ready, webhook_ready
    global webhook_on, chat_kinds_on
    NOTIFICATIONS = NotificationService(
        log=log, now_str=now_str, to_int=to_int, notif_on=notif_on,
        get_version=lambda: VERSION,
        get_email=lambda: EMAIL,
        get_webhook=lambda: WEBHOOK,
        get_sms=lambda: SMS,
        get_policies=lambda: ESCALATION_POLICIES,
        get_templates=lambda: NOTIF_TEMPLATES,
        get_escalation_state=lambda: ESCALATION_STATE,
        escalation_lock=ESC_LOCK,
        get_notification_actions=lambda: (CFG.get('notification_actions') or []),
        get_language=lambda: language_from_config(CFG),
        webpush_send=lambda text: threading.Thread(
            target=WEBPUSH.send_all, args=(text,), daemon=True).start(),
        get_tg_on=lambda: RUNTIME.get_tg_on(), get_token=lambda: RUNTIME.token,
        get_chats=lambda: CHATS,
        emailq=EMAILQ, hookq=HOOKQ, smsq=SMSQ, outq=OUTQ,
        email_max_queue=EMAIL_MAX_QUEUE, hook_max_queue=HOOK_MAX_QUEUE, sms_max_queue=SMS_MAX_QUEUE,
        tg_max_queue=TG_MAX_QUEUE, tg_max_pending=TG_MAX_PENDING,
        tg_session=_tg_session, hook_session=_hook_session,
        outbox=NotificationOutbox(
            lambda: DBM, log=log,
            caps={"telegram": TG_MAX_QUEUE, "email": EMAIL_MAX_QUEUE,
                  "webhook": HOOK_MAX_QUEUE, "slack": HOOK_MAX_QUEUE,
                  "teams": HOOK_MAX_QUEUE, "sms": SMS_MAX_QUEUE}),
    )
    notify = NOTIFICATIONS.notify
    tg_send = NOTIFICATIONS.tg_send
    tg_worker = NOTIFICATIONS.tg_worker
    email_send = NOTIFICATIONS.email_send
    email_worker = NOTIFICATIONS.email_worker
    webhook_send = NOTIFICATIONS.webhook_send
    chat_send = NOTIFICATIONS.chat_send
    webhook_worker = NOTIFICATIONS.webhook_worker
    sms_send = NOTIFICATIONS.sms_send
    sms_worker = NOTIFICATIONS.sms_worker
    sms_ready = NOTIFICATIONS.sms_ready
    email_ready = NOTIFICATIONS.email_ready
    webhook_ready = NOTIFICATIONS.webhook_ready
    webhook_on = NOTIFICATIONS.webhook_on
    chat_kinds_on = NOTIFICATIONS.chat_kinds_on

    # خدمة التنبيهات: الحساب في backend/services/alerts.py بلقطة أجهزة/SNMP.
    global ALERT_SERVICE, active_alerts
    ALERT_SERVICE = AlertService(
        db_exec=db_exec,
        devices_snapshot=_devices_snapshot,
        get_snmp=lambda: SNMP,
        snmp_lock=RUNTIME.snmp_lock,
        get_snmp_state=lambda: RUNTIME.snmp_state,
        maintenance_map=maintenance_map,
        as_int=_as_int,
        as_range=_as_range,
        dev_limit=_dev_limit,
        security_findings=lambda: list(SECURITY_STATE.get("findings") or []) + list(ANOMALY_STATE.get("items") or []),
    )
    active_alerts = ALERT_SERVICE.active_alerts

    _STATE_READY = True



def notif_on(kind):
    return bool(NOTIF.get(kind, True))


def _sync_runtime_scalars():
    """Mirror rebound scalar globals into RUNTIME (single source sync point)."""
    if RUNTIME is None:
        return
    RUNTIME.sync_scalars(
        interval=INTERVAL, thresh=THRESH, workers=WORKERS,
        probe_timeout=PROBE_TIMEOUT, tg_on=TG_ON, token=TOKEN,
        chats=list(CHATS), snmp_on=SNMP_ON,
        dash_host=DASH_HOST, dash_port=DASH_PORT,
        basic_auth_enabled=BASIC_AUTH_ENABLED,
        events_keep_days=EVENTS_KEEP_DAYS, hb_hour=HB_HOUR,
        metrics_on=METRICS_ON, metrics_step=METRICS_STEP,
        metrics_keep_days=METRICS_KEEP_DAYS,
        live_seconds=LIVE_SECONDS,
        ping_samples=PING_SAMPLES, ping_interval=PING_INTERVAL,
        ping_timeout=PING_TIMEOUT,
        metrics_rollup_on=METRICS_ROLLUP_ON,
        metrics_rollup_keep_days=METRICS_ROLLUP_KEEP_DAYS,
        disc_on=DISC_ON, auth_max_fails=AUTH_MAX_FAILS,
        auth_block_seconds=AUTH_BLOCK_SECONDS,
        dash_pw=DASH_PW, viewer_pw=VIEWER_PW, operator_pw=OPERATOR_PW,
        mfa_secret=MFA_SECRET, tls_cert=TLS_CERT, tls_key=TLS_KEY,
    )


def apply_runtime_config(cfg):
    """يطبّق الإعدادات فوراً على العاملين في الخلفية دون إعادة تشغيل."""
    global TOKEN, CHATS, TOKEN_OK, TG_ON, INTERVAL, THRESH, WORKERS, PROBE_TIMEOUT
    global PING_TRACKER, EVENTS_KEEP_DAYS, HB_HOUR
    global DASH_PW, VIEWER_PW, OPERATOR_PW, MFA_SECRET, BASIC_AUTH_ENABLED, DASH_HOST, DASH_PORT, LIVE_SECONDS, DISC, SCAN, _DR, DISC_ON, NOTIF
    global AUTH_MAX_FAILS, AUTH_BLOCK_SECONDS
    global SNMP, SNMP_ON, EMAIL, METRICS, METRICS_ON, METRICS_STEP, METRICS_KEEP_DAYS
    global METRICS_ROLLUP_ON, METRICS_ROLLUP_KEEP_DAYS, RETENTION, WEBHOOK, SMS, THRESHOLDS_DEFAULTS
    cfg = _normalize_config(cfg)
    dash = cfg["dashboard"]
    effective_dash_password = (os.environ.get("NABD_DASH_PASSWORD_HASH", "")
                               or os.environ.get("NABD_DASH_PASSWORD", "")
                               or str(dash.get("password") or ""))
    _validate_dashboard_binding(dash.get("host") or "127.0.0.1",
                                effective_dash_password)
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
    old_passwords = (DASH_PW, VIEWER_PW, OPERATOR_PW)
    DASH_PW = (os.environ.get("NABD_DASH_PASSWORD_HASH", "")
               or os.environ.get("NABD_DASH_PASSWORD", "")
               or str(dash.get("password") or ""))
    VIEWER_PW = (os.environ.get("NABD_VIEWER_PASSWORD_HASH", "")
                 or os.environ.get("NABD_VIEWER_PASSWORD", "")
                 or str(dash.get("viewer_password") or ""))
    OPERATOR_PW = (os.environ.get("NABD_OPERATOR_PASSWORD_HASH", "")
                   or os.environ.get("NABD_OPERATOR_PASSWORD", "")
                   or str(dash.get("operator_password") or ""))
    MFA_SECRET = os.environ.get("NABD_MFA_SECRET", "") or str(dash.get("mfa_secret") or "")
    BASIC_AUTH_ENABLED = bool(dash.get("basic_auth_enabled", True))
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
    DISC_ON = not _discover_missing()
    old_snmp = SNMP if isinstance(SNMP, dict) else {}
    new_snmp = cfg["snmp"]
    if (old_snmp.get("community") != new_snmp.get("community") or
            old_snmp.get("port") != new_snmp.get("port")):
        with RUNTIME.snmp_lock:
            RUNTIME.snmp_prev.clear()
    SNMP = new_snmp
    SNMP_ON = bool(SNMP.get("enabled", True))
    EMAIL = cfg["email"]
    WEBHOOK = cfg["webhook"]
    SMS = cfg.get("sms") or {}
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
    NOTIF.clear()
    NOTIF.update(cfg["notifications"])
    # threshold templates (type-based) -> runtime SNMP defaults
    try:
        _tpl = ((cfg.get('snmp') or {}).get('threshold_templates') or {})
        THRESHOLDS_DEFAULTS.clear()
        THRESHOLDS_DEFAULTS.update({
            "server": dict(_tpl.get("server") or {"cpu_warn": 85, "mem_warn": 85, "rtt_warn": 200.0, "sfp_rx_min": -20.0}),
            "switch": dict(_tpl.get("switch") or {"cpu_warn": 80, "mem_warn": 80, "rtt_warn": 100.0, "sfp_rx_min": -20.0}),
            "ap":     dict(_tpl.get("ap") or {"cpu_warn": 75, "mem_warn": 75, "rtt_warn": 50.0, "sfp_rx_min": -20.0}),
            "router": dict(_tpl.get("router") or {"cpu_warn": 80, "mem_warn": 80, "rtt_warn": 100.0, "sfp_rx_min": -20.0}),
            "default": {"cpu_warn": (cfg.get("snmp") or {}).get("cpu_warn", 85), "mem_warn": (cfg.get("snmp") or {}).get("mem_warn", 85), "rtt_warn": (cfg.get("snmp") or {}).get("rtt_warn", 200.0), "sfp_rx_min": (cfg.get("snmp") or {}).get("sfp_rx_min", -20.0)},
        })
    except Exception:
        pass
    with CFG_LOCK:
        CFG.clear()
        CFG.update(cfg)
    if RUNTIME is not None:
        RUNTIME.cfg = CFG
        RUNTIME.notif = NOTIF
        _sync_runtime_scalars()
    try:
        _configure_snmp_service()
    except Exception:
        pass


def config_for_save():
    with CFG_LOCK:
        return _normalize_config(CFG)


def save_config_file(cfg):
    # التحقق قبل أي كتابة حتى لا يُحفظ إعداد يمنع الإقلاع التالي أو يعرّض اللوحة.
    normalized = _normalize_config(cfg)
    dash = normalized.get("dashboard") or {}
    effective_password = (os.environ.get("NABD_DASH_PASSWORD_HASH", "")
                          or os.environ.get("NABD_DASH_PASSWORD", "")
                          or str(dash.get("password") or ""))
    _validate_dashboard_binding(dash.get("host") or "127.0.0.1", effective_password)
    _backup(CONFIG_PATH)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(render_config(_normalize_config(cfg)))
    if os.name != "nt":
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
    os.replace(tmp, CONFIG_PATH)
    if os.name != "nt":
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except Exception:
            pass


_PASSWORD_FIELDS = {"admin": "password", "viewer": "viewer_password",
                    "operator": "operator_password"}
_PASSWORD_ENV = {"admin": "NABD_DASH_PASSWORD", "viewer": "NABD_VIEWER_PASSWORD",
                 "operator": "NABD_OPERATOR_PASSWORD"}


def _migrate_password_hash(role, password):
    """يرحّل كلمة مرور قديمة (نص صريح) إلى تجزئة بعد دخول ناجح.

    يتجاهل الأدوار المعطّلة بمتغيرات البيئة (تبقى كما هي)، ويحدّث الإعدادات
    الحيّة مباشرة بدل `apply_runtime_config` حتى لا تُلغى الجلسات الأخرى.
    """
    global DASH_PW, VIEWER_PW, OPERATOR_PW
    field = _PASSWORD_FIELDS.get(role)
    env = _PASSWORD_ENV.get(role, "")
    if not field or os.environ.get(env) or os.environ.get(env + "_HASH"):
        return False
    with CFG_LOCK:
        stored = str((CFG.get("dashboard") or {}).get(field) or "")
    if not stored or not passwords.needs_upgrade(stored):
        return False
    if not passwords.verify_password(password, stored):
        return False
    hashed = passwords.hash_password(password)
    with CFG_LOCK:
        cfg = _normalize_config(CFG)
        cfg["dashboard"][field] = hashed
    try:
        save_config_file(cfg)
    except Exception as e:
        log(f"تعذر ترحيل كلمة مرور {role} إلى تجزئة: {e}")
        return False
    with CFG_LOCK:
        CFG.clear()
        CFG.update(cfg)
    if role == "admin":
        DASH_PW = hashed
    elif role == "viewer":
        VIEWER_PW = hashed
    else:
        OPERATOR_PW = hashed
    return True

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
_tg_session = requests.Session()
_hook_session = requests.Session()
STARTED_AT = time.time()
RTT_RE = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)
TG_MAX_QUEUE = 500
TG_MAX_PENDING = 500


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"[{now_str()}] {msg}", flush=True)


DEVICE_STORE = DeviceStore(DEVICES_PATH, log=log)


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
    days = RUNTIME.get_events_keep_days() if RUNTIME is not None else EVENTS_KEEP_DAYS
    cutoff = time.time() - days * 86400
    try:
        db_exec("DELETE FROM events WHERE ts < ?", (cutoff,))
        db_exec("DELETE FROM incidents WHERE ended IS NOT NULL AND ended < ?", (cutoff,))
        db_exec("DELETE FROM wifi_clients WHERE last_seen < ?", (cutoff,))
        db_exec("DELETE FROM audit_log WHERE ts < ?", (cutoff,))
        db_exec("DELETE FROM notification_outbox WHERE status IN ('sent','dead','dropped') AND updated_at < ?", (cutoff,))
        # ننسى غير المعروف الذي لم يعد له أثر، ونُبقي ما سمّاه المستخدم
        db_exec("DELETE FROM known_macs WHERE known=0 AND first_seen < ? "
                "AND mac NOT IN (SELECT mac FROM wifi_clients)", (cutoff,))
    except Exception as e:
        log(f"تعذر تنظيف الأحداث القديمة: {e}")


def prune_samples():
    """يضغط القديم إلى متوسطات ساعية ثم ينظف السجلات المساندة."""
    days = RUNTIME.get_metrics_keep_days() if RUNTIME is not None else METRICS_KEEP_DAYS
    cutoff = time.time() - days * 86400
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
    bootstrap()
    try:
        if not DBM.ensure_schema():
            log(f"تعذر تهيئة قاعدة البيانات: {DBM._schema_error}")
            return
        prune_events()
        prune_samples()
        log(f"قاعدة البيانات: {DBM.driver} — {DBM.status().get('version', '')}")
    except Exception as e:
        log(f"تعذر تهيئة قاعدة البيانات: {e}")


CEP_ENGINE = None

def _ensure_cep_engine():
    global CEP_ENGINE
    if CEP_ENGINE is None:
        try:
            from backend.services.cep import CEPEngine
            CEP_ENGINE = CEPEngine(cfg_getter=lambda: CFG)
        except Exception:
            CEP_ENGINE = None
    return CEP_ENGINE


def _cep_context(name, ip=None):
    # لا نأخذ LOCK هنا لأن log_event قد تُستدعى من مسارات تمسك LOCK بالفعل.
    try:
        d = DEVS.get(name) or {}
        d = dict(d)
    except Exception:
        d = {}
    ctx = {
        'parent': d.get('parent'),
        'kind_device': d.get('kind'),
        'group': d.get('group') or d.get('site') or '',
        'ip': ip or d.get('ip'),
    }
    return ctx


def log_event(ts, name, ip, etype):
    try:
        db_exec("INSERT INTO events VALUES (?,?,?,?)", (ts, name, ip, etype))
    except Exception as e:
        log(f"تعذر تحميل الإعدادات: {e}")
    try:
        eng = _ensure_cep_engine()
        if eng is not None:
            eng.process({'ts': ts, 'name': name, 'ip': ip, 'kind': etype}, context=_cep_context(name, ip))
    except Exception:
        pass



# ---------------------------------------------------------------- القياسات وSLA
from backend.services.reports import (  # noqa: E402
    SAMPLE_RANGES, SAMPLE_SOURCE,
)


def record_samples(force=False):
    """Save one metrics point per device (delegates to backend.services.reports)."""
    global LAST_SAMPLE
    from backend.services.reports import record_samples as _record
    metrics_on = RUNTIME.get_metrics_on() if RUNTIME is not None else METRICS_ON
    metrics_step = RUNTIME.get_metrics_step() if RUNTIME is not None else METRICS_STEP
    count, LAST_SAMPLE = _record(
        force=force, metrics_on=metrics_on, last_sample=LAST_SAMPLE,
        metrics_step=metrics_step, lock=LOCK, devs=DEVS, runtime=RUNTIME,
        sample_store=SAMPLE_STORE, log=log)
    return count


def metrics_series(name, range_key="24h", max_points=240):
    from backend.services.reports import metrics_series as _ms
    keep_days = RUNTIME.get_metrics_keep_days() if RUNTIME is not None else METRICS_KEEP_DAYS
    step = RUNTIME.get_metrics_step() if RUNTIME is not None else METRICS_STEP
    return _ms(name, range_key, max_points, db_exec=db_exec, sample_ranges=SAMPLE_RANGES,
               sample_source=SAMPLE_SOURCE, metrics_keep_days=keep_days,
               metrics_step=step)


def sla_report(range_key="24h"):
    from backend.services.reports import sla_report as _sr
    keep_days = RUNTIME.get_metrics_keep_days() if RUNTIME is not None else METRICS_KEEP_DAYS
    step = RUNTIME.get_metrics_step() if RUNTIME is not None else METRICS_STEP
    return _sr(range_key, db_exec=db_exec, sample_ranges=SAMPLE_RANGES,
               sample_source=SAMPLE_SOURCE, metrics_keep_days=keep_days,
               metrics_step=step, lock=LOCK, devs=DEVS,
               maintenance_seconds=maintenance_seconds)


def smart_summary(range_key="24h"):
    from backend.services.reports import smart_summary as _ss
    return _ss(range_key, db_exec=db_exec, sample_ranges=SAMPLE_RANGES,
               sla_report_fn=sla_report)


def smart_summary_text(range_key="24h"):
    from backend.services.reports import smart_summary_text as _sst
    return _sst(range_key, smart_summary_fn=smart_summary,
                sample_ranges=SAMPLE_RANGES, fmt_dur=fmt_dur)

_REPORT_SCHED_LAST = None

def _report_html(range_key="24h"):
    rep = sla_report(range_key) or {"devices": [], "summary": {}, "top_down": []}
    s = rep.get("summary") or {}
    rows = rep.get("devices") or []
    top = rep.get("top_down") or []
    branding = (CFG.get("reports") or {}) if isinstance(CFG, dict) else {}
    org_name = str(branding.get("org_name") or "نبض").strip() or "نبض"
    logo_url = str(branding.get("logo_url") or "").strip()
    if logo_url and not (logo_url.startswith(("http://", "https://", "/"))):
        logo_url = ""
    def esc(v):
        return (str(v if v is not None else "—")
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&#39;"))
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
    logo_html = f'<img class="s-91ce442e" src="{esc(logo_url)}" alt="logo">' if logo_url else ''
    html = """<!doctype html><html lang=ar dir=rtl><head><meta charset=utf-8><script src="/static/boot.js"></script>
<title>تقرير SLA - {org}</title>
<link rel="stylesheet" href="/static/report.css"></head><body>
<div class="brand">{logo}<div><h1>تقرير توفر الخدمة (SLA) — {org}</h1>
<div class=mut>المدة: {rng} · تم الإنشاء: {now} · الفترة: {since} → {until}</div></div></div>
<div class=cards>
  <div class=card>الأجهزة<b>{devices}</b></div>
  <div class=card>المراقَبة<b>{monitored}</b></div>
  <div class=card>متوسط التوفر<b>{pct_sum}</b></div>
  <div class=card>الانقطاعات<b>{outages}</b></div>
  <div class=card>زمن التوقف الكلي<b>{downtime}</b></div>
  <div class=card>MTTR<b>{mttr}</b></div>
  <div class=card>تغطية القياس<b>{coverage}</b></div>
</div>
<h2 class="s-09499613">أكثر الأجهزة سقوطاً</h2>
<table><thead><tr><th>الجهاز</th><th>المجموعة</th><th>انقطاعات</th><th>زمن التوقف</th><th>MTTR</th><th>التوفر</th></tr></thead>
<tbody>{top_rows}</tbody></table>
<h2 class="s-09499613">تفاصيل الأجهزة</h2>
<table><thead><tr><th>الجهاز</th><th>IP</th><th>المجموعة</th><th>التوفر</th><th>RTT</th><th>انقطاعات</th><th>التوقف</th><th>MTTR</th><th>MTBF</th><th>عينات</th></tr></thead>
<tbody>{rows}</tbody></table>
<script src="/static/i18n.js" defer></script></body></html>""".format(
        org=esc(org_name), logo=logo_html, rng=esc(range_key), now=esc(now),
        since=esc(datetime.fromtimestamp(rep.get('since',0)).strftime('%Y-%m-%d %H:%M')),
        until=esc(datetime.fromtimestamp(rep.get('until',0)).strftime('%Y-%m-%d %H:%M')),
        devices=esc(s.get('devices',0)), monitored=esc(s.get('monitored',0)),
        pct_sum=pct(s.get('pct')), outages=esc(s.get('outages',0)),
        downtime=sec(s.get('downtime')), mttr=sec(s.get('mttr')),
        coverage=pct(s.get('coverage_pct')),
        top_rows="".join(top_tr) or '<tr><td colspan=6>لا توجد بيانات</td></tr>',
        rows="".join(tr) or '<tr><td colspan=10>لا توجد بيانات</td></tr>')
    return html

def _build_scheduled_report_message(range_key="24h"):
    rep = sla_report(range_key) or {}
    s = rep.get("summary") or {}
    top = (rep.get("top_down") or [])[:5]
    lines = [
        f"تقرير Nabd المجدول ({range_key})",
        f"الأجهزة: {s.get('devices',0)} | المراقبة: {s.get('monitored',0)} | التوفر: {s.get('pct','—')}%",
        f"الانقطاعات: {s.get('outages',0)} | زمن التوقف: {fmt_dur(s.get('downtime') or 0)} | MTTR: {fmt_dur(s.get('mttr') or 0) if s.get('mttr') is not None else '—'}",
    ]
    if top:
        lines.append("أكثر الأجهزة مشاكل:")
        for d in top:
            lines.append(f"- {d.get('name','?')}: انقطاعات {d.get('outages',0)}، توقف {fmt_dur(d.get('downtime') or 0)}")
    return "\n".join(lines)

def maybe_send_scheduled_report(now=None, force=False, range_key=None):
    global _REPORT_SCHED_LAST
    cfg = (CFG.get("reports") or {}) if isinstance(CFG, dict) else {}
    if not force and not bool(cfg.get("schedule_enabled")):
        return {"ok": True, "skipped": "disabled"}
    dt = datetime.fromtimestamp(now or time.time())
    freq = str(cfg.get("schedule_frequency") or "daily").lower()
    hour = int(cfg.get("schedule_hour", 8) or 0)
    minute = int(cfg.get("schedule_minute", 0) or 0)
    rng = str(range_key or cfg.get("schedule_range") or "24h")
    slot = dt.strftime("%Y-%m-%d") + f"-{hour:02d}:{minute:02d}-{freq}-{rng}"
    if freq == "weekly":
        target_day = int(cfg.get("schedule_day_of_week", 0) or 0) % 7
        if dt.weekday() != target_day and not force:
            return {"ok": True, "skipped": "day"}
        slot = dt.strftime("%Y-W%W") + f"-{target_day}-{hour:02d}:{minute:02d}-{freq}-{rng}"
    if not force:
        if (dt.hour, dt.minute) != (hour, minute):
            return {"ok": True, "skipped": "time"}
        if _REPORT_SCHED_LAST == slot:
            return {"ok": True, "skipped": "already"}
    msg = _build_scheduled_report_message(rng)
    notify(msg, "daily_report")
    _REPORT_SCHED_LAST = slot
    return {"ok": True, "sent": True, "slot": slot, "range": rng, "message": msg}



# ---------------------------------------------------------------- الصيانة والتنبيهات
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


def maintenance_scope_names(scope):
    """يحل نطاق الصيانة إلى أسماء أجهزة موجودة في الجرد.

    يقبل: اسم جهاز، ``group:اسم القسم``، ``kind:نوع الجهاز``، أو ``all``.
    """
    scope = str(scope or "").strip()
    if not scope:
        return []
    with LOCK:
        devices = [dict(d) for d in DEVS.values()]
    if scope == "all":
        return sorted(d.get("name") for d in devices if d.get("name"))
    if scope.startswith("group:"):
        group = scope[6:].strip()
        return sorted(d.get("name") for d in devices
                      if (d.get("group") or "") == group and d.get("name"))
    if scope.startswith("kind:"):
        kind = scope[5:].strip().lower()
        return sorted(d.get("name") for d in devices
                      if str(d.get("kind") or "").lower() == kind and d.get("name"))
    if scope.startswith("device:"):
        scope = scope[7:].strip()
    return [scope] if any(d.get("name") == scope for d in devices) else []


def latest_maint_row(name):
    """آخر نافذة صيانة يدوية (خارج الجدولة) لجهاز."""
    try:
        rows = db_exec("SELECT id, started, ended FROM maintenance_log "
                       "WHERE name=? AND schedule_id IS NULL "
                       "ORDER BY started DESC LIMIT 1", (name,))
        return rows[0] if rows else None
    except Exception:
        return None


def recompute_maintenance(name):
    """يعيد بناء حالة الصيانة الفعلية من نوافذ السجل (يدوي/مجدول/محدد)."""
    now = time.time()
    try:
        rows = db_exec("SELECT MAX(ended) FROM maintenance_log "
                       "WHERE name=? AND ended>?", (name, now))
        end = rows[0][0] if rows and rows[0][0] else 0
    except Exception:
        end = 0
    try:
        if end > now:
            DBM.upsert("maintenance", {"name": name, "until": end}, conflict="name")
            return float(end)
        db_exec("DELETE FROM maintenance WHERE name=?", (name,))
    except Exception:
        pass
    return 0


def set_maintenance(name, minutes):
    """يفعّل/يوقف الصيانة، ويسجّل نافذتها الزمنية لاستبعادها من تقارير SLA."""
    minutes = _as_int(minutes, 0, 0)
    now = time.time()
    if minutes <= 0:
        # الإيقاف اليدوي ينهي أي نافذة نشطة لهذا الجهاز (يدوية أو مجدولة)
        db_exec("UPDATE maintenance_log SET ended=? WHERE name=? AND ended>?",
                (now, name, now))
        db_exec("DELETE FROM maintenance WHERE name=?", (name,))
        return 0
    until = now + min(minutes, 60 * 24 * 60) * 60
    row = latest_maint_row(name)
    if row and (row[2] or 0) > now:
        db_exec("UPDATE maintenance_log SET ended=? WHERE id=?", (until, row[0]))
    else:
        db_exec("INSERT INTO maintenance_log(name, started, ended) VALUES (?,?,?)",
                (name, now, until))
    return recompute_maintenance(name)


MAINT_SCHED_DONE = {}

def apply_maintenance_schedules(now=None):
    """يفعّل نوافذ الصيانة (الأسبوعية المتكررة والمحددة) عند حلول وقتها.

    النطاق: اسم جهاز، ``group:اسم المجموعة``، ``kind:نوع الجهاز`` أو ``all``.
    النافذة المحددة تستخدم ``starts_at``/``ends_at`` المطلقين، والأسبوعية تستخدم
    ``weekday``/``start_min``/``duration_min``. تُسجَّل النافذة في maintenance_log
    مع ``schedule_id`` حتى تُستبعد من تقارير SLA وتُمكن إلغاؤها لاحقاً.
    """
    now = now or time.time()
    try:
        rows = db_exec("SELECT id, scope, weekday, start_min, duration_min, "
                       "starts_at, ends_at FROM maintenance_schedule WHERE enabled=1")
    except Exception:
        return 0
    if not rows:
        return 0
    dt = datetime.fromtimestamp(now)
    applied = 0
    for sid, scope, weekday, start_min, duration_min, starts_at, ends_at in rows:
        if starts_at is not None and ends_at is not None:
            # نافذة محددة بوقت مطلق
            try:
                start, end = float(starts_at), float(ends_at)
            except (TypeError, ValueError):
                continue
            done_key = f"o{sid}"
        else:
            # نافذة أسبوعية متكررة
            try:
                if int(weekday) != dt.weekday():
                    continue
                midnight = dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
                start = midnight + int(start_min) * 60
                end = start + max(5, int(duration_min)) * 60
            except (TypeError, ValueError):
                continue
            done_key = f"w{sid}"
        if not (start <= now < end):
            continue
        if MAINT_SCHED_DONE.get(done_key) == start:
            continue
        names = maintenance_scope_names(scope)
        for name in names:
            if end <= maintenance_until(name):
                continue
            try:
                DBM.upsert("maintenance", {"name": name, "until": end}, conflict="name")
                db_exec("INSERT INTO maintenance_log(name, started, ended, schedule_id) "
                        "VALUES (?,?,?,?)", (name, start, end, sid))
            except Exception as e:
                log(f"تعذر تفعيل صيانة مجدولة لـ {name}: {e}")
                continue
            with LOCK:
                ip = (DEVS.get(name) or {}).get("ip", "-")
            log_event(now, name, ip, "maintenance_on")
            applied += 1
        MAINT_SCHED_DONE[done_key] = start
    if applied:
        log(f"بدأت صيانة مجدولة لـ {applied} جهاز")
        bump_status()
    return applied


def maintenance_windows(name, since, until=None):
    """نوافذ الصيانة التي تقاطع الفترة المطلوبة، داخل حدودها ومدموجة."""
    until = time.time() if until is None else until
    if until <= since:
        return []
    try:
        rows = db_exec("SELECT started, ended FROM maintenance_log "
                       "WHERE name=? AND ended>? AND started<?", (name, since, until))
    except Exception:
        return []
    spans = []
    for start, end in rows:
        a, b = max(start, since), min(end, until)
        if b > a:
            spans.append((a, b))
    spans.sort()
    merged = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            if b > merged[-1][1]:
                merged[-1] = (merged[-1][0], b)
        else:
            merged.append((a, b))
    return merged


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
        DBM.upsert("alert_acks",
                   {"key": key, "name": name, "status": status, "note": note,
                    "at": now, "updated_at": now},
                   conflict="key")
    except Exception:
        # توافق مع قواعد بيانات قديمة جداً
        DBM.upsert("alert_acks", {"key": key, "name": name, "at": now}, conflict="key")
    return True


# ---------------------------------------------------------------- الأجهزة

def parse_sensors(value, strict=False):
    """واجهة توافق قديمة لتحليل مستشعرات الجهاز."""
    return _parse_device_sensors(value, strict=strict, log=log)


def dev_settings(row):
    """واجهة توافق قديمة لإعدادات الجهاز."""
    return _device_settings(row, parse_sensors_fn=parse_sensors)


def make_dev(row):
    """واجهة توافق قديمة لبناء حالة الجهاز داخل الذاكرة."""
    return _make_device(row, parse_sensors_fn=parse_sensors)


def load_devices():
    return DEVICE_STORE.load(valid_ip=valid_ip)


# ---------------------------------------------------------------- تحميل/حفظ الأجهزة
CSV_FIELDS = DEVICE_STORE.csv_fields
CSV_LOCK = DEVICE_STORE.csv_lock


def _read_csv_rows():
    """واجهة توافق قديمة لقراءة الأجهزة."""
    return DEVICE_STORE.read_rows()


def _write_csv_rows(rows, fields=None):
    """واجهة توافق قديمة لكتابة الأجهزة."""
    return DEVICE_STORE.write_rows(rows, fields)


def _backup(path):
    return DEVICE_STORE.backup(path)


def normalize_device(data):
    """يحفظ الأجهزة إلى CSV. يُستدعى عند التعديل من الواجهة."""
    return _normalize_device(data, valid_ip=valid_ip, parse_sensors=parse_sensors)


def add_device(data):
    return DEVICE_STORE.add(data)


def update_device(old_name, data):
    return DEVICE_STORE.update(old_name, data)


def delete_device(name):
    return DEVICE_STORE.delete(name)


def ping(ip, timeout=None, samples=None, interval=None):
    """Enhanced ping with jitter and packet loss measurement.
    Returns: (up, rtt_ms, packet_loss, min_rtt, max_rtt, avg_rtt, jitter_ms)
    """
    timeout = PING_TIMEOUT if timeout is None else timeout
    samples = PING_SAMPLES if samples is None else samples
    interval = PING_INTERVAL if interval is None else interval
    samples_list = []
    for _i in range(samples):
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


def check_http(ip, port=80, timeout=None):
    """Check HTTP/HTTPS endpoint availability and basic responsiveness."""
    timeout = PING_TIMEOUT if timeout is None else timeout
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
                ssock.recv(4096)
        return True, round((time.time() - started) * 1000, 1), "OK"
    except Exception as e:
        return False, 0, str(e)[:100]


def check_tcp(ip, port, timeout=None):
    """Check TCP port connectivity."""
    timeout = PING_TIMEOUT if timeout is None else timeout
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
    """يشخّص سبب انقطاع جهاز (مفوّض إلى backend.services.diagnosis)."""
    from backend.services.diagnosis import diagnose_down as _diagnose_down
    return _diagnose_down(
        items, lock=LOCK, devs=DEVS, snmp_on=lambda: RUNTIME.get_snmp_on(),
        snmp_candidates=snmp_candidates, poll_device=poll_device,
        snmp_snapshot=snmp_snapshot, tcp_alive=tcp_alive,
        diagnose=diagnose, root_cause=root_cause,
        update_incident=update_incident, notify=notify, log=log)


def poll_recovered(names):
    """يستعلم SNMP بعد عودة الأجهزة لتحديث اللقطات (مفوّض للخدمة)."""
    from backend.services.diagnosis import poll_recovered as _poll_recovered
    return _poll_recovered(names, snmp_candidates=snmp_candidates,
                           poll_device=poll_device, log=log)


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


# ---------------------------------------------------------------- دورة الفحص
def send_group(items, icon, title, tail_fn, kind=None):
    from backend.services.orchestrator import send_group as _sg
    return _sg(items, icon, title, tail_fn, kind, now_str=now_str, notify=notify)


def cycle():
    from backend.services.orchestrator import cycle as _cycle
    return _cycle(
        lock=LOCK, devs=DEVS, as_targets=as_targets,
        ProbeScheduler=ProbeScheduler, PingProbe=PingProbe,
        probe_timeout=RUNTIME.get_probe_timeout(), workers=RUNTIME.get_workers(),
        publisher=COLLECTOR_PUBLISHER, ping_tracker_get=lambda: PING_TRACKER,
        threshold=RUNTIME.get_thresh(), chain_has_down=chain_has_down, log_event=log_event,
        open_incident=open_incident, update_incident=update_incident,
        close_incidents=close_incidents, affected_by=affected_by,
        maintenance_map=maintenance_map, net=NET, now_str=now_str, fmt_dur=fmt_dur,
        notify=notify, diagnose_down=diagnose_down, poll_recovered=poll_recovered,
        snmp_on_get=lambda: RUNTIME.get_snmp_on(),
        send_group_fn=lambda items, icon, title, tail_fn, kind=None: send_group(items, icon, title, tail_fn, kind),
        threading_mod=threading)


CONFIG_BACKUP_STATE = {"last": 0.0, "last_result": None}


def _cfg_backup_dir():
    cb = (CFG.get("config_backup") or {})
    d = str(cb.get("dir") or "backups/configs").strip() or "backups/configs"
    p = Path(d)
    if not p.is_absolute():
        p = Path(BASE) / p
    p.mkdir(parents=True, exist_ok=True)
    return p


def _safe_name(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "").strip())[:120] or "device"


def _config_backup_command(dev, cb):
    kind = str((dev or {}).get("kind") or "").strip().lower()
    cmds = cb.get("commands") or {}
    cmd = str(cmds.get(kind) or cmds.get("default") or "").strip()
    if not cmd:
        if kind in ("mikrotik", "router", "routeros"):
            cmd = "/export show-sensitive"
        elif kind in ("cisco",):
            cmd = "show running-config"
        elif kind in ("ubiquiti", "ubnt"):
            cmd = "cat /tmp/system.cfg"
    return cmd


def _fetch_config_ssh(dev, cmd, cb):
    ip = str((dev or {}).get("ip") or "").strip()
    if not ip or not cmd:
        raise RuntimeError("لا يوجد IP أو أمر نسخ مناسب")
    from backend.services.ssh_policy import (
        SSHPolicyError, configure_paramiko, resolve_policy, system_ssh_args,
    )
    ssh = (cb.get("ssh") or {})
    policy = resolve_policy(ssh, default_strict=True)
    user = policy.user
    password = policy.password
    port = policy.port
    timeout = policy.timeout
    env = dict(os.environ)
    try:
        # Validate up-front so we never silently fall back to an insecure path.
        from backend.services.ssh_policy import validate_policy
        validate_policy(policy)
    except SSHPolicyError as e:
        raise RuntimeError(f"سياسة SSH غير آمنة: {e}") from e

    # طريقة 1: paramiko إن وجد
    try:
        import paramiko  # type: ignore
        client = paramiko.SSHClient()
        configure_paramiko(client, policy, paramiko)
        client.connect(ip, port=port, username=user, password=password,
                       timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                       allow_agent=False, look_for_keys=True)
        try:
            _stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
        finally:
            client.close()
        if out.strip():
            return out.replace("\r\n", "\n")
        if err.strip():
            raise RuntimeError(err.strip()[:300])
        return out
    except Exception as e:
        paramiko_err = e
    # طريقة 2: ssh النظام (يعتمد على مفاتيح/agent)
    ssh_bin = shutil.which("ssh")
    if ssh_bin:
        args = [ssh_bin] + system_ssh_args(policy)
        args += [f"{user}@{ip}" if user else ip, cmd]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 5, env=env)
        out = (proc.stdout or "").replace("\r\n", "\n")
        err = (proc.stderr or "").strip()
        if proc.returncode == 0 and out.strip():
            return out
        raise RuntimeError(err[:300] or f"ssh exited {proc.returncode}; paramiko: {paramiko_err}")
    raise RuntimeError(f"لا يوجد paramiko ولا ssh. آخر خطأ: {paramiko_err}")


def list_config_backups(name=None):
    root = _cfg_backup_dir()
    items = []
    dirs = [root / _safe_name(name)] if name else [p for p in root.iterdir() if p.is_dir()]
    for d in sorted(dirs):
        if not d.exists():
            continue
        files = sorted([p for p in d.glob("*.txt") if p.is_file()], key=lambda x: x.name, reverse=True)
        latest = d / "latest.txt"
        items.append({
            "name": d.name,
            "count": len(files),
            "latest": latest.name if latest.exists() else (files[0].name if files else None),
            "files": [f.name for f in files[:30]],
        })
    return items


def get_config_backup_file(name, fname):
    root = _cfg_backup_dir()
    safe = _safe_name(name)
    fn = Path(str(fname)).name
    if not fn.endswith('.txt') and not fn.endswith('.diff.txt'):
        return None
    p = (root / safe / fn).resolve()
    if root.resolve() not in p.parents:
        return None
    return str(p) if p.exists() else None


def get_config_backup_diff(name, a, b):
    pa = get_config_backup_file(name, a)
    pb = get_config_backup_file(name, b)
    if not pa or not pb:
        return {"ok": False, "error": "الملف غير موجود"}
    ta = Path(pa).read_text(encoding='utf-8', errors='replace').splitlines(keepends=True)
    tb = Path(pb).read_text(encoding='utf-8', errors='replace').splitlines(keepends=True)
    diff = ''.join(difflib.unified_diff(ta, tb, fromfile=a, tofile=b))
    return {"ok": True, "name": name, "a": a, "b": b, "changed": bool(diff.strip()), "diff": diff[:200000]}


def config_backup_status():
    cb = (CFG.get("config_backup") or {})
    return {
        "ok": True,
        "enabled": bool(cb.get("enabled")),
        "interval_hours": cb.get("interval_hours", 24),
        "last": CONFIG_BACKUP_STATE.get("last"),
        "last_result": CONFIG_BACKUP_STATE.get("last_result"),
        "items": list_config_backups(),
    }


def run_config_backups(name=None, force=False):
    cb = (CFG.get("config_backup") or {})
    if not cb.get("enabled") and not force:
        return {"ok": False, "error": "النسخ الاحتياطي للإعدادات غير مفعّل"}
    now = time.time()
    interval = _as_int(cb.get("interval_hours", 24), 24, 1) * 3600
    if not force and now - float(CONFIG_BACKUP_STATE.get("last") or 0) < interval:
        return {"ok": True, "skipped": True}
    root = _cfg_backup_dir()
    results = []
    changed = []
    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    if name:
        devs = [d for d in devs if d.get("name") == name]
    # افتراضياً: أجهزة الشبكة فقط
    targets = [d for d in devs if str(d.get("kind") or "").lower() in {"router","mikrotik","switch","cisco","ubiquiti","ubnt","routeros"}]
    if name and devs and not targets:
        targets = devs
    for dev in targets:
        dname = dev.get("name") or dev.get("ip")
        safe = _safe_name(dname)
        cmd = _config_backup_command(dev, cb)
        item = {"name": dname, "ip": dev.get("ip"), "ok": False}
        try:
            if not cmd:
                raise RuntimeError("لا يوجد أمر نسخ مناسب لنوع الجهاز")
            out = _fetch_config_ssh(dev, cmd, cb)
            ddir = root / safe
            ddir.mkdir(parents=True, exist_ok=True)
            ts = time.strftime('%Y%m%d-%H%M%S', time.localtime(now))
            fpath = ddir / f"{ts}.txt"
            fpath.write_text(out, encoding='utf-8')
            latest = ddir / 'latest.txt'
            prev = latest.read_text(encoding='utf-8', errors='replace') if latest.exists() else ''
            diff = ''.join(difflib.unified_diff(prev.splitlines(keepends=True), out.splitlines(keepends=True), fromfile='previous', tofile=ts+'.txt'))
            if prev and diff.strip():
                (ddir / f"{ts}.diff.txt").write_text(diff[:200000], encoding='utf-8')
                changed.append({"name": dname, "file": fpath.name})
                try:
                    notify(f"⚙️ تغير إعدادات الجهاز {dname} ({dev.get('ip')})\nتم حفظ نسخة جديدة واكتشاف اختلاف عن النسخة السابقة.", "config_change")
                    log_event(now, dname, dev.get('ip','-'), 'config_changed')
                except Exception:
                    pass
            latest.write_text(out, encoding='utf-8')
            # retention
            keep = _as_int(cb.get('keep', 30), 30, 1)
            files = sorted(ddir.glob('*.txt'), key=lambda x: x.name, reverse=True)
            for oldf in files[keep+5:]:
                try: oldf.unlink()
                except Exception: pass
            item.update({"ok": True, "file": fpath.name, "changed": bool(prev and diff.strip())})
        except Exception as e:
            item["error"] = str(e)[:300]
        results.append(item)
    CONFIG_BACKUP_STATE["last"] = now
    CONFIG_BACKUP_STATE["last_result"] = {"ok": True, "count": len(results), "changed": changed, "results": results[:50]}
    return CONFIG_BACKUP_STATE["last_result"]


EXPIRY_STATE = {"last": 0.0, "items": [], "notified": {}}
LICENSE_STATE = {"state": None}


def check_license_state(now=None):
    """إنفاذ ناعم للترخيص: إشعار عند تغيّر الحالة فقط، بلا أي منع."""
    from license import current_license_assessment

    now = time.time() if now is None else float(now)
    assessed = current_license_assessment(len(DEVS), now=now)
    state = assessed.get("state")
    previous = LICENSE_STATE.get("state")
    LICENSE_STATE["state"] = state
    if not assessed.get("configured") or state == previous:
        return assessed
    warnings = assessed.get("warnings") or []
    if warnings:
        text = "\n".join(w.get("message", "") for w in warnings)
        try:
            notify(f"🔑 تنبيه ترخيص نبض\n{text}", "license")
        except Exception:
            pass
        try:
            log_event(now, "license", "-", f"license_{state}")
        except Exception:
            pass
    return assessed


def _parse_expiry_date(text):
    if not text:
        return None
    text = str(text).strip()
    fmts = [
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%d-%b-%Y",
        "%b %d %H:%M:%S %Y %Z",
    ]
    for fmt in fmts:
        try:
            return datetime.strptime(text.replace('Z','').strip(), fmt.replace('Z','').strip())
        except Exception:
            pass
    # try fromisoformat-like
    try:
        return datetime.fromisoformat(text.replace('Z', '+00:00')).replace(tzinfo=None)
    except Exception:
        return None


def _ssl_days_left(host, port=443, timeout=10):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert() or {}
    not_after = cert.get('notAfter')
    if not not_after:
        return None, None
    # e.g. 'Jun  6 12:00:00 2026 GMT'
    dt = None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            dt = datetime.strptime(not_after, fmt)
            break
        except Exception:
            pass
    if dt is None:
        dt = _parse_expiry_date(not_after)
    if dt is None:
        return None, not_after
    days = (dt - datetime.utcnow()).total_seconds() / 86400.0
    return days, dt.strftime('%Y-%m-%d')


def _whois_expiry_days(domain, timeout=10):
    domain = str(domain or '').strip().lower()
    if not domain:
        return None, None, 'domain missing'
    # try system whois first
    whois_bin = shutil.which('whois')
    raw = ''
    if whois_bin:
        try:
            p = subprocess.run([whois_bin, domain], capture_output=True, text=True, timeout=timeout)
            raw = (p.stdout or '') + '\n' + (p.stderr or '')
        except Exception:
            raw = ''
    if not raw:
        # minimal socket whois
        server = 'whois.iana.org'
        try:
            with socket.create_connection((server, 43), timeout=timeout) as s:
                s.sendall((domain + '\r\n').encode())
                resp = b''
                while True:
                    chunk = s.recv(4096)
                    if not chunk: break
                    resp += chunk[:65536]
            text = resp.decode('utf-8', errors='replace')
            m = re.search(r'whois:\s*(\S+)', text, re.I)
            if m:
                server = m.group(1).strip()
            with socket.create_connection((server, 43), timeout=timeout) as s:
                q = domain + '\r\n'
                if 'nic.ru' in server: q = domain + '\r\n'
                s.sendall(q.encode())
                resp = b''
                while True:
                    chunk = s.recv(4096)
                    if not chunk: break
                    resp += chunk[:65536]
                    if len(resp) > 200000: break
            raw = resp.decode('utf-8', errors='replace')
        except Exception as e:
            return None, None, str(e)[:200]
    # parse expiry
    patterns = [
        r'Registry Expiry Date:\s*([^\n\r]+)',
        r'Expiry Date:\s*([^\n\r]+)',
        r'Expiration Date:\s*([^\n\r]+)',
        r'paid-till:\s*([^\n\r]+)',
        r'renewal date:\s*([^\n\r]+)',
        r'Expiry date:\s*([^\n\r]+)',
    ]
    for pat in patterns:
        m = re.search(pat, raw, re.I)
        if m:
            dt = _parse_expiry_date(m.group(1).strip())
            if dt:
                days = (dt - datetime.utcnow()).total_seconds() / 86400.0
                return days, dt.strftime('%Y-%m-%d'), None
    return None, None, 'لم يتم العثور على تاريخ الانتهاء'


ANOMALY_STATE = {"last": 0.0, "items": []}
AUTO_REMEDIATION_STATE = {"last": 0.0, "actions": {}, "history": []}


def _anomaly_baseline(name, metric, now, lookback_days=14):
    if metric not in ("rtt", "cpu"):
        return None
    since = now - lookback_days * 86400
    hour = time.localtime(now).tm_hour
    rows = db_exec(f"SELECT ts, {metric} FROM samples WHERE name=? AND ts>=? AND {metric} IS NOT NULL ORDER BY ts DESC LIMIT 5000", (name, since))
    vals = []
    for ts, v in rows or []:
        try:
            if time.localtime(float(ts)).tm_hour == hour:
                vals.append(float(v))
        except Exception:
            pass
    if not vals:
        return None
    avg = sum(vals) / len(vals)
    var = sum((x-avg)*(x-avg) for x in vals) / max(1, len(vals)-1)
    std = var ** 0.5
    return {"avg": avg, "std": std, "count": len(vals)}


def check_anomaly_detection(force=False):
    ad = (CFG.get('anomaly_detection') or {}) if isinstance(CFG, dict) else {}
    if not ad.get('enabled') and not force:
        return
    now = time.time()
    if not force and now - float(ANOMALY_STATE.get('last') or 0) < 600:
        return
    ANOMALY_STATE['last'] = now
    lookback = _as_int(ad.get('lookback_days', 14), 14, 3)
    min_samples = _as_int(ad.get('min_samples', 10), 10, 3)
    rtt_mult = float(ad.get('rtt_multiplier', 2.0) or 2.0)
    rtt_min = float(ad.get('rtt_min_ms', 20) or 20)
    cpu_delta = float(ad.get('cpu_delta', 25) or 25)
    items = []
    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    for d in devs:
        name = d.get('name')
        if not name:
            continue
        # latest sample
        rows = db_exec("SELECT ts,rtt,cpu,mem FROM samples WHERE name=? ORDER BY ts DESC LIMIT 1", (name,))
        if not rows:
            continue
        ts, rtt, cpu, mem = rows[0]
        # RTT anomaly
        if rtt is not None:
            base = _anomaly_baseline(name, 'rtt', now, lookback)
            if base and base['count'] >= min_samples and base['avg'] >= 1:
                cur = float(rtt)
                if cur >= rtt_min and cur > base['avg'] * rtt_mult and (cur - base['avg']) >= rtt_min:
                    items.append({
                        'key': f"anomaly_rtt:{name}",
                        'name': name, 'ip': d.get('ip',''), 'kind': 'anomaly_rtt', 'type': 'anomaly_rtt',
                        'severity': 'warning',
                        'message': f"RTT غير طبيعي: {cur:.0f}ms (المعتاد ~{base['avg']:.0f}ms في هذه الساعة)",
                        'detail': f"baseline_avg={base['avg']:.1f} baseline_std={base['std']:.1f} samples={base['count']}",
                        'since': now, 'ts': now,
                    })
        # CPU anomaly
        if cpu is not None:
            base = _anomaly_baseline(name, 'cpu', now, lookback)
            if base and base['count'] >= min_samples:
                cur = float(cpu)
                if cur >= 60 and cur >= base['avg'] + cpu_delta:
                    items.append({
                        'key': f"anomaly_cpu:{name}",
                        'name': name, 'ip': d.get('ip',''), 'kind': 'anomaly_cpu', 'type': 'anomaly_cpu',
                        'severity': 'warning',
                        'message': f"CPU أعلى من المعتاد: {cur:.0f}% (المعتاد ~{base['avg']:.0f}%)",
                        'detail': f"baseline_avg={base['avg']:.1f} baseline_std={base['std']:.1f} samples={base['count']}",
                        'since': now, 'ts': now,
                    })
    # notify on new anomalies (cooldown per key)
    notified = ANOMALY_STATE.setdefault('notified', {})
    for it in items:
        key = f"{it['kind']}:{it['name']}"
        if now - float(notified.get(key) or 0) >= 1800:
            try:
                notify(f"📈 تنبيه شذوذ: {it['name']}\n{it['message']}\n{it.get('detail','')}", 'anomaly')
                log_event(now, it['name'], it.get('ip','-'), it['kind'])
                notified[key] = now
            except Exception:
                pass
    ANOMALY_STATE['items'] = items[:200]


_REMEDIATION_LOCK = None
REMEDIATION_LOCK_OWNERS = {}
_AUDIT_OUTBOX = None


def _get_remediation_lock():
    global _REMEDIATION_LOCK
    if _REMEDIATION_LOCK is None:
        from backend.services.remediation_lock import RemediationLock
        ar = (CFG.get('auto_remediation') or {}) if isinstance(CFG, dict) else {}
        _REMEDIATION_LOCK = RemediationLock(
            db_exec, ttl=_as_int(ar.get('lock_ttl_seconds', 600), 600, 30))
    return _REMEDIATION_LOCK


def _get_audit_outbox():
    global _AUDIT_OUTBOX
    if _AUDIT_OUTBOX is None:
        from backend.services.audit_outbox import AuditOutbox
        _AUDIT_OUTBOX = AuditOutbox(db_exec)
    return _AUDIT_OUTBOX


def _audit_persist(rec):
    """Write one audit record to audit_log + events. Returns list of errors."""
    errors = []
    try:
        db_exec("INSERT INTO audit_log(ts,role,ip,action,target,details) VALUES(?,?,?,?,?,?)",
                (float(rec.get('ts') or time.time()), 'system', str(rec.get('ip') or '-'),
                 'auto_remediation', str(rec.get('target') or '-'), json.dumps(rec, ensure_ascii=False)[:2000]))
    except Exception as e:
        errors.append(f'db:{e}')
    try:
        log_event(float(rec.get('ts') or time.time()), str(rec.get('target') or 'auto-remediation'), str(rec.get('ip') or '-'), 'auto_remediation')
    except Exception as e:
        errors.append(f'event:{e}')
    return errors


def _remediation_audit(rec):
    """Persist audit; if the live write fails, fall back to the durable outbox.

    A record is considered safely audited when either the live write succeeds or
    it is durably queued for retry.  Only when *both* fail do we fail closed.
    """
    errors = _audit_persist(rec)
    if not errors:
        try:
            _get_audit_outbox().flush(lambda item: not _audit_persist(item))
        except Exception:
            pass
        return True
    rec['audit_warning'] = '; '.join(errors)[:300]
    try:
        rid = _get_audit_outbox().enqueue(dict(rec))
        rec['audit_outbox_id'] = rid
        rec['audit_queued'] = True
        try:
            log(f"[auto-remediation] audit write failed, queued for retry: {rec['audit_warning']}")
        except Exception:
            pass
        return True
    except Exception as e:
        rec['audit_warning'] = ((str(rec.get('audit_warning') or '') + f'; outbox:{e}')[:300])
        try:
            log(f"[auto-remediation] audit logging failed: {rec['audit_warning']}")
        except Exception:
            pass
        return False


def _remediation_lock_acquire(key, ttl=300):
    try:
        lease = _get_remediation_lock().acquire(key, ttl=ttl)
    except Exception:
        return False
    if not lease:
        return False
    REMEDIATION_LOCK_OWNERS[key] = {'owner': lease.get('owner'), 'token': lease.get('token'), 'ttl': ttl}
    return True


def _remediation_lock_release(key):
    lease = REMEDIATION_LOCK_OWNERS.pop(key, None)
    if not lease:
        return
    owner = lease.get('owner') if isinstance(lease, dict) else lease
    token = lease.get('token') if isinstance(lease, dict) else None
    if not owner:
        return
    try:
        _get_remediation_lock().release(key, owner=owner, token=token)
    except Exception:
        pass


def _remediation_lock_renew(key):
    lease = REMEDIATION_LOCK_OWNERS.get(key)
    if not isinstance(lease, dict):
        return False
    owner = lease.get('owner')
    ttl = lease.get('ttl') or 300
    if not owner:
        return False
    try:
        new_token = _get_remediation_lock().renew(key, owner=owner, ttl=ttl)
        if not new_token:
            return False
        lease['token'] = new_token
        return True
    except Exception:
        return False


def _remediation_record(rec, notify_text=None, notify_type='auto_remediation'):
    AUTO_REMEDIATION_STATE.setdefault('history', []).append(rec)
    AUTO_REMEDIATION_STATE['history'] = AUTO_REMEDIATION_STATE['history'][-200:]
    audit_ok = _remediation_audit(rec)
    rec['audit_ok'] = bool(audit_ok)
    if not audit_ok:
        # Fail-closed for sensitive operations: do not report success without audit trail.
        rec['ok'] = False
        rec['status'] = 'FAILED_AUDIT'
        rec['status_note'] = ((str(rec.get('status_note') or '') + '; ') if rec.get('status_note') else '') + 'audit logging failed'
        try:
            notify(f"⚠️ فشل تسجيل تدقيق Auto-Remediation للهدف {rec.get('target') or '-'} ({rec.get('action') or '-'}) - تم اعتباره فشلًا", 'auto_remediation_audit')
        except Exception:
            pass
        return rec
    if notify_text:
        try:
            notify(notify_text, notify_type)
        except Exception:
            pass
    return rec


def _remediation_ssh_exec(cfg, host, command, *, timeout=15):
    """Execute a remediation SSH command with strict host-key verification."""
    from backend.services.auto_remediation import remediation_ssh_settings
    from backend.services.ssh_policy import (
        SSHPolicyError, configure_paramiko, resolve_policy,
    )
    import paramiko  # type: ignore

    ssh = remediation_ssh_settings(cfg)
    policy = resolve_policy(ssh, default_strict=True)
    user = policy.user
    password = policy.password
    port = policy.port
    timeout = int(ssh.get('timeout', timeout) or timeout)

    if not host:
        raise RuntimeError('missing ssh host')
    if not user:
        raise RuntimeError('missing ssh user')

    client = paramiko.SSHClient()
    try:
        configure_paramiko(client, policy, paramiko)
    except SSHPolicyError as e:
        raise RuntimeError(f'insecure ssh policy: {e}') from e

    client.connect(host, port=port, username=user, password=password,
                   timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                   allow_agent=False, look_for_keys=False)
    try:
        _stdin, stdout, stderr = client.exec_command(command, timeout=timeout + 15)
        out = stdout.read().decode('utf-8', errors='replace')
        err = stderr.read().decode('utf-8', errors='replace')
        exit_status = stdout.channel.recv_exit_status()
    finally:
        client.close()
    return {'ok': exit_status == 0, 'exit_status': exit_status, 'stdout': out, 'stderr': err}


def _remediation_poe_cycle(dev, cfg, *, dry_run=False):
    from backend.services.auto_remediation import validate_parent_port, build_poe_cycle_command
    parent_name = str((dev or {}).get('parent') or '').strip()
    parent_port = str((dev or {}).get('parent_port') or '').strip()
    if not parent_name:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'parent is required for poe_cycle'}
    if not parent_port:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'parent_port is required for poe_cycle'}
    try:
        safe_port = validate_parent_port(parent_port)
    except Exception as e:
        return {'ok': False, 'status': 'REJECTED', 'detail': str(e)[:200]}
    parent = DEVS.get(parent_name)
    if not parent:
        return {'ok': False, 'status': 'REJECTED', 'detail': f'parent device not found: {parent_name}'}
    # Relationship checks: target must be assigned to this exact parent and port.
    if str(dev.get('parent') or '').strip() != parent_name:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'device/parent relationship mismatch'}
    if str(dev.get('parent_port') or '').strip() != safe_port:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'device parent_port mismatch'}
    if str(parent.get('name') or '').strip() == str(dev.get('name') or '').strip():
        return {'ok': False, 'status': 'REJECTED', 'detail': 'invalid self-parent relationship'}
    parent_kind = str(parent.get('kind') or '').strip().lower()
    if parent_kind and parent_kind not in ('mikrotik', 'router', 'switch'):
        return {'ok': False, 'status': 'REJECTED', 'detail': f'parent device kind not supported for PoE: {parent_kind}'}
    # Conservative PoE capability/port proof from local trusted inventory and/or
    # an optional live, read-only RouterOS PoE query (opt-in). Fail closed.
    from backend.services.poe_inventory import verify_poe_port
    ar = (cfg.get('auto_remediation') or {}) if isinstance(cfg, dict) else {}
    host = str(parent.get('ip') or '').strip()
    if not host:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'parent IP missing'}

    live_query = None
    if not dry_run and bool(ar.get('live_poe_inventory', False)):
        def live_query():
            res = _remediation_ssh_exec(cfg, host, '/interface/ethernet/poe/print terse')
            if not res.get('ok'):
                raise RuntimeError(
                    (res.get('stderr') or res.get('stdout') or 'live PoE query failed')[:200])
            return (res.get('stdout') or '') + '\n' + (res.get('stderr') or '')

    proof = verify_poe_port(parent, safe_port, cfg, live_query=live_query)
    if not proof.get('ok'):
        return {
            'ok': False,
            'status': 'REJECTED',
            'detail': str(proof.get('reason') or 'PoE port not verified')[:300],
            'poe_source': proof.get('source'),
        }
    cmd = build_poe_cycle_command(safe_port)
    if dry_run:
        return {'ok': True, 'status': 'DRY_RUN', 'detail': f'dry-run: would cycle PoE on {parent_name} port {safe_port}', 'command_preview': cmd, 'parent': parent_name, 'port': safe_port, 'poe_source': proof.get('source')}
    try:
        res = _remediation_ssh_exec(cfg, host, cmd)
    except Exception as e:
        msg = str(e)
        # never leak password; errors here should not contain it
        return {'ok': False, 'status': 'FAILED', 'detail': f'ssh/exec error: {msg[:240]}', 'parent': parent_name, 'port': safe_port}
    ok = bool(res.get('ok'))
    detail = ((res.get('stdout') or '') + ('\n' + res.get('stderr') if res.get('stderr') else '')).strip()
    if not detail:
        detail = f'exit {res.get("exit_status")}'
    return {'ok': ok, 'status': 'SUCCESS' if ok else 'FAILED', 'detail': detail[:300], 'parent': parent_name, 'port': safe_port, 'exit_status': res.get('exit_status')}


def check_auto_remediation():
    from backend.services.auto_remediation import evaluate_policy
    ar = (CFG.get('auto_remediation') or {}) if isinstance(CFG, dict) else {}
    if not ar.get('enabled'):
        return
    rules = [r for r in (ar.get('rules') or []) if isinstance(r, dict) and r.get('enabled', True)]
    if not rules:
        return
    now = time.time()
    try:
        alerts = (active_alerts() or {}).get('alerts', [])
    except Exception:
        alerts = []
    in_progress = AUTO_REMEDIATION_STATE.setdefault('in_progress', set())
    for a in alerts:
        atype = str(a.get('type') or '')
        name = str(a.get('name') or '')
        ip = str(a.get('ip') or '')
        kind = str(a.get('kind') or '').lower()
        dev = next((d for d in DEVS.values() if d.get('name') == name or d.get('ip') == ip), None)
        for rule in rules:
            if str(rule.get('when_type') or '') != atype:
                continue
            nc = str(rule.get('name_contains') or '').lower()
            rk = str(rule.get('kind') or '').lower()
            if nc and nc not in name.lower():
                continue
            if rk and rk != kind:
                continue
            action = str(rule.get('action') or 'webhook').lower().strip()
            rkey = f"{rule.get('name')}|{action}|{atype}|{name}|{ip}"
            bucket = AUTO_REMEDIATION_STATE.setdefault('actions', {}).setdefault(rkey, [])
            bucket[:] = [t for t in bucket if now - t < 3600]
            last_ts = bucket[-1] if bucket else None
            decision = evaluate_policy(CFG if isinstance(CFG, dict) else {}, rule, action=action, now=now, last_ts=last_ts, count_last_hour=len(bucket))
            if not decision.allowed:
                # Record only meaningful rejects to avoid spam (cooldown/limit are common).
                if decision.reason not in ('cooldown active', 'hourly limit reached'):
                    rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                           'ok': False, 'status': 'REJECTED', 'detail': decision.reason[:300], 'dry_run': bool(decision.dry_run)}
                    _remediation_record(rec)
                continue
            if rkey in in_progress:
                rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                       'ok': False, 'status': 'REJECTED', 'detail': 'duplicate/concurrent execution blocked', 'dry_run': bool(decision.dry_run)}
                _remediation_record(rec)
                continue
            if not _remediation_lock_acquire(rkey, ttl=300):
                rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                       'ok': False, 'status': 'REJECTED', 'detail': 'distributed lock active/failed', 'dry_run': bool(decision.dry_run)}
                _remediation_record(rec)
                continue
            # Durable idempotency: at most one real side effect per cooldown window
            # across workers, even if in-memory bookkeeping is lost on restart.
            idem_key = None
            idem_owner = REMEDIATION_LOCK_OWNERS.get(rkey)
            if not decision.dry_run:
                idem_window = max(60, int(rule.get('cooldown_minutes', 60) or 60) * 60)
                idem_key = f"{rkey}|{int(now // idem_window)}"
                try:
                    claimed = _get_remediation_lock().claim_action(idem_key, owner=idem_owner)
                except Exception:
                    claimed = False
                if not claimed:
                    rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                           'ok': False, 'status': 'REJECTED', 'detail': 'duplicate action blocked by idempotency key', 'dry_run': False}
                    _remediation_record(rec)
                    _remediation_lock_release(rkey)
                    continue
            in_progress.add(rkey)
            try:
                result = {'ok': False, 'status': 'FAILED', 'detail': 'unsupported action'}
                lease_info = REMEDIATION_LOCK_OWNERS.get(rkey) or {}
                rec['fence_token'] = lease_info.get('token') if isinstance(lease_info, dict) else None
                if not _remediation_lock_renew(rkey):
                    result = {'ok': False, 'status': 'FAILED', 'detail': 'lease renew failed (fencing)'}
                elif action == 'webhook':
                    url = str(rule.get('url') or '').strip()
                    if not url:
                        result = {'ok': False, 'status': 'REJECTED', 'detail': 'webhook url missing'}
                    elif not url.startswith(('http://', 'https://')) or len(url) > 2000:
                        result = {'ok': False, 'status': 'REJECTED', 'detail': 'webhook url invalid'}
                    elif decision.dry_run:
                        result = {'ok': True, 'status': 'DRY_RUN', 'detail': f'dry-run: would POST webhook to {url[:120]}'}
                    else:
                        try:
                            from urllib.parse import urlsplit as _urlsplit
                            import ipaddress as _ipaddress, socket as _socket
                            _p = _urlsplit(url)
                            _host = (_p.hostname or '').strip().lower()
                            if not _host or _host == 'localhost' or _host.endswith('.local'):
                                raise ValueError('internal destination blocked')
                            _port = _p.port or (443 if _p.scheme == 'https' else 80)
                            for _info in _socket.getaddrinfo(_host, _port, type=_socket.SOCK_STREAM):
                                _ip = _ipaddress.ip_address(_info[4][0])
                                if (_ip.is_private or _ip.is_loopback or _ip.is_link_local or _ip.is_reserved
                                        or _ip.is_multicast or _ip.is_unspecified):
                                    raise ValueError('internal destination blocked')
                            resp = requests.post(url, json={'source':'nabd','rule':rule.get('name'),'type':atype,'name':name,'ip':ip,'ts':now}, timeout=10, allow_redirects=False)
                            if 300 <= resp.status_code < 400:
                                result = {'ok': False, 'status': 'FAILED', 'detail': 'webhook redirect blocked'}
                            else:
                                ok = 200 <= resp.status_code < 300
                                result = {'ok': ok, 'status': 'SUCCESS' if ok else 'FAILED', 'detail': f'webhook {resp.status_code}'}
                        except Exception as e:
                            result = {'ok': False, 'status': 'FAILED', 'detail': f'webhook error: {str(e)[:200]}'}
                elif action == 'reboot':
                    if not dev:
                        result = {'ok': False, 'status': 'REJECTED', 'detail': 'device not found'}
                    elif decision.dry_run:
                        result = {'ok': True, 'status': 'DRY_RUN', 'detail': f'dry-run: would reboot device {name or ip}'}
                    else:
                        reboot_fn = globals().get('reboot_device')
                        if callable(reboot_fn):
                            try:
                                res = reboot_fn(dev)
                                ok = bool(res.get('ok')) if isinstance(res, dict) else bool(res)
                                result = {'ok': ok, 'status': 'SUCCESS' if ok else 'FAILED', 'detail': str(res)[:300]}
                            except Exception as e:
                                result = {'ok': False, 'status': 'FAILED', 'detail': f'reboot error: {str(e)[:200]}'}
                        else:
                            result = {'ok': False, 'status': 'FAILED', 'detail': 'reboot action unavailable'}
                elif action == 'poe_cycle':
                    if not dev:
                        result = {'ok': False, 'status': 'REJECTED', 'detail': 'device not found'}
                    else:
                        result = _remediation_poe_cycle(dev, CFG if isinstance(CFG, dict) else {}, dry_run=decision.dry_run)
                else:
                    result = {'ok': False, 'status': 'REJECTED', 'detail': f'unsupported action: {action}'}

                # Only consume cooldown/quota for real execution attempts (not dry-run, not rejected validation).
                if result.get('status') in ('SUCCESS', 'FAILED'):
                    bucket.append(now)
                rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                       'ok': bool(result.get('ok')), 'status': result.get('status'), 'detail': str(result.get('detail') or '')[:300],
                       'dry_run': bool(decision.dry_run)}
                for k in ('parent', 'port', 'exit_status'):
                    if k in result:
                        rec[k] = result.get(k)
                notify_text = None
                if rec['status'] == 'SUCCESS':
                    notify_text = f"🛠️ إجراء تلقائي ({rule.get('name')}): {action} على {name} ({ip}) — نجاح"
                elif rec['status'] == 'FAILED':
                    notify_text = f"⚠️ فشل إجراء تلقائي ({rule.get('name')}): {action} على {name} ({ip}) — {rec['detail'][:180]}"
                elif rec['status'] == 'DRY_RUN':
                    notify_text = f"🧪 Dry-run ({rule.get('name')}): {action} على {name} ({ip}) — لم يتم تنفيذ أي إجراء"
                _remediation_record(rec, notify_text=notify_text)
            finally:
                in_progress.discard(rkey)
                if idem_key:
                    try:
                        status = str((result or {}).get('status') or '')
                        if status in ('SUCCESS', 'FAILED'):
                            _get_remediation_lock().complete_action(
                                idem_key, owner=idem_owner, status=status)
                        else:
                            # Rejected/dry-run/unsupported never produced a side effect.
                            _get_remediation_lock().clear_action(idem_key, owner=idem_owner)
                    except Exception:
                        pass
                _remediation_lock_release(rkey)


def check_expiry_monitor(force=False):
    em = (CFG.get('expiry_monitor') or {}) if isinstance(CFG, dict) else {}
    if not em.get('enabled') and not force:
        return
    now = time.time()
    interval = _as_int(em.get('interval_hours', 12), 12, 1) * 3600
    if not force and now - float(EXPIRY_STATE.get('last') or 0) < interval:
        return
    timeout = _as_int(em.get('timeout', 10), 10, 2)
    warn_days = [int(x) for x in (em.get('warn_days') or [30, 7]) if str(x).strip()]
    if not warn_days: warn_days = [30, 7]
    items = []
    for t in (em.get('targets') or []):
        name = str(t.get('name') or '').strip()
        url = str(t.get('url') or '').strip()
        domain = str(t.get('domain') or '').strip()
        host = domain
        if url:
            try:
                from urllib.parse import urlparse
                host = urlparse(url).hostname or host
            except Exception:
                pass
        if not host and url:
            host = url.replace('https://','').replace('http://','').split('/')[0]
        rec = {'name': name or host, 'host': host, 'url': url, 'domain': domain or host, 'ts': now}
        # SSL
        if url.lower().startswith('https://') or (host and not domain_only_marker(t)):
            try:
                days, exp = _ssl_days_left(host, 443, timeout=timeout)
                rec['ssl_days_left'] = round(days, 2) if days is not None else None
                rec['ssl_expires'] = exp
            except Exception as e:
                rec['ssl_error'] = str(e)[:200]
        # Domain WHOIS
        dom = domain or host
        if dom:
            try:
                days, exp, err = _whois_expiry_days(dom, timeout=timeout)
                rec['domain_days_left'] = round(days, 2) if days is not None else None
                rec['domain_expires'] = exp
                if err:
                    rec['domain_error'] = err
            except Exception as e:
                rec['domain_error'] = str(e)[:200]
        items.append(rec)
        # alerts
        for kind, days_left, exp in (('ssl', rec.get('ssl_days_left'), rec.get('ssl_expires')), ('domain', rec.get('domain_days_left'), rec.get('domain_expires'))):
            if days_left is None:
                continue
            matched = None
            for w in sorted(set(int(x) for x in warn_days), reverse=True):
                if days_left <= w:
                    matched = w
            if matched is not None:
                sev = 'حرج' if days_left <= min(warn_days) else 'تحذير'
                label = 'شهادة SSL' if kind == 'ssl' else 'النطاق'
                msg = f"⚠️ {label} لـ {rec['name']} ({host}) ينتهي خلال {int(days_left)} يوم" + (f" ({exp})" if exp else '')
                nkey = f"{kind}:{host}:{matched}"
                last_n = float((EXPIRY_STATE.get('notified') or {}).get(nkey) or 0)
                if now - last_n >= 86400:
                    try:
                        notify(msg, f"{kind}_expiry")
                        log_event(now, rec['name'], host or '-', f"{kind}_expiry")
                        EXPIRY_STATE.setdefault('notified', {})[nkey] = now
                    except Exception:
                        pass
                rec['alert'] = {'kind': kind, 'days_left': days_left, 'warn': matched, 'severity': sev, 'message': msg}
                break
    EXPIRY_STATE['last'] = now
    EXPIRY_STATE['items'] = items


def domain_only_marker(t):
    # if user explicitly wants domain only (no url) we still may check ssl if host resolves; keep simple
    return False



AGENT_STATE = {"agents": {}, "last": None}


def _agent_auth(req):
    # Return (agent_name_or_None, mode, error). mode: bound|legacy|none.
    cfg = (CFG.get('agents') or {}) if isinstance(CFG, dict) else {}
    tokens = cfg.get('tokens') or []
    authz = req.headers.get('Authorization', '')
    cand = ''
    if authz.lower().startswith('bearer '):
        cand = authz.split(' ', 1)[1].strip()
    if not cand:
        cand = str(req.headers.get('X-Nabd-Agent-Token') or '').strip()
    if not cand:
        return None, 'none', 'missing token'
    allow_legacy = bool(cfg.get('allow_legacy_tokens', False))
    for t in tokens:
        if isinstance(t, dict):
            tok = str(t.get('token') or '').strip()
            name = str(t.get('name') or t.get('agent') or '').strip()
            if tok and cand == tok:
                return (name or None), 'bound', None
        else:
            tok = str(t or '').strip()
            if tok and cand == tok:
                if not allow_legacy:
                    return None, 'none', 'legacy token disabled'
                req_name = str(req.args.get('agent') or req.headers.get('X-Nabd-Agent-Name') or '').strip()
                return (req_name or None), 'legacy', None
    return None, 'none', 'invalid token'


def _agent_token_ok(req):
    agent, mode, err = _agent_auth(req)
    return bool(mode in ('bound', 'legacy') and err is None and (agent is not None or mode == 'legacy'))



def agents_status():
    cfg = (CFG.get('agents') or {}) if isinstance(CFG, dict) else {}
    now = time.time()
    agents = {}
    for name, a in (AGENT_STATE.get('agents') or {}).items():
        row = dict(a or {})
        last = float(row.get('last_seen') or 0)
        age = max(0, now - last) if last else None
        row['age_seconds'] = age
        row['online'] = bool(last and age <= 120)
        row['stale'] = bool(last and age > 120)
        # include latest host metrics summary (from memory or DB fallback)
        hm = row.get('host_metrics_latest')
        if isinstance(hm, dict):
            row['host_metrics_latest'] = list(hm.values())[:20]
        elif not row.get('host_metrics_latest'):
            try:
                row['host_metrics_latest'] = _agent_host_metrics_latest(name, limit=20)
            except Exception:
                row['host_metrics_latest'] = []
        agents[name] = row
    return {"ok": True, "enabled": bool(cfg.get('enabled')), "agents": agents, "last": AGENT_STATE.get('last'), "now": now}


def agent_make_config(data, host_url=''):
    name = str((data or {}).get('name') or 'branch-1').strip()[:80] or 'branch-1'
    token = str((data or {}).get('token') or '').strip() or secrets.token_urlsafe(24)
    server = str((data or {}).get('server') or host_url or '').strip().rstrip('/')
    config = {
        'server': server or 'http://YOUR-NABD-SERVER:8080',
        'token': token,
        'agent': name,
        'interval': int((data or {}).get('interval') or 30),
        'timeout': int((data or {}).get('timeout') or 2),
        'insecure_tls': False,
        'collect_host_metrics': True,
        'devices': [
            {'name': 'Router', 'ip': '192.168.1.1'},
            {'name': 'Switch', 'ip': '192.168.1.2'}
        ]
    }
    cmd = f"python nabd_agent.py agent-{name}.json"
    note = 'أضف هذا التوكن ككائن مرتبط بالوكيل في agents.tokens على الخادم المركزي (name/token) ثم طبّق الإعدادات. الوكيل الجديد يرسل أيضاً مقاييس الخادم (CPU/RAM/Disk) تلقائياً.'
    token_entry = {'name': name, 'token': token}
    return {'ok': True, 'agent': name, 'token': token, 'token_entry': token_entry, 'config': config, 'command': cmd, 'note': note}


def _agent_cfg_for(name, cfg):
    out = {}
    for t in (cfg.get('tokens') or []):
        if isinstance(t, dict):
            tname = str(t.get('name') or t.get('agent') or '').strip()
            if tname and tname == name:
                out = t
                break
    return out


def _to_int(value, default=0):
    try:
        return int(value)
    except Exception:
        try:
            return int(default)
        except Exception:
            return 0


def agent_get_config(req):
    cfg = (CFG.get('agents') or {}) if isinstance(CFG, dict) else {}
    if not cfg.get('enabled'):
        return {"ok": False, "error": "agents disabled"}, 403
    bound_name, mode, err = _agent_auth(req)
    if err is not None or mode == 'none':
        return {"ok": False, "error": "unauthorized"}, 401
    requested = str(req.args.get('agent') or req.headers.get('X-Nabd-Agent-Name') or '').strip()
    if mode == 'bound':
        if not bound_name:
            return {"ok": False, "error": "token not bound to agent"}, 403
        if requested and requested != bound_name:
            return {"ok": False, "error": "agent identity mismatch"}, 403
        agent_name = bound_name
    else:
        # legacy token mode (backward compat): require explicit agent name
        agent_name = requested
        if not agent_name:
            return {"ok": False, "error": "agent name required"}, 400
    with LOCK:
        devs = [dict(d) for d in DEVS.values() if str(d.get('agent') or '').strip() == agent_name]
    devices = [{"name": d.get("name"), "ip": d.get("ip"), "kind": d.get("kind"), "group": d.get("group")} for d in devs if d.get("ip")]
    per = _agent_cfg_for(agent_name, cfg)
    watched = per.get('watched_services') if isinstance(per, dict) else None
    if watched is None:
        watched = cfg.get('watched_services')
    if not isinstance(watched, list):
        watched = []
    watched = [str(x).strip()[:120] for x in watched if str(x).strip()][:20]
    interval = _to_int(per.get('interval'), _to_int(cfg.get('interval'), 30))
    timeout = _to_int(per.get('timeout'), _to_int(cfg.get('timeout'), 2))
    collect_host = bool(per.get('collect_host_metrics', cfg.get('collect_host_metrics', True)))
    return {
        "ok": True, "agent": agent_name,
        "interval": max(5, min(3600, interval)),
        "timeout": max(1, min(30, timeout)),
        "collect_host_metrics": collect_host,
        "watched_services": watched,
        "devices": devices, "count": len(devices), "ts": time.time(), "auth_mode": mode
    }


def check_agents_offline():
    cfg = (CFG.get('agents') or {}) if isinstance(CFG, dict) else {}
    if not cfg.get('enabled'):
        return
    now = time.time()
    notified = AGENT_STATE.setdefault('offline_notified', {})
    for name, a in (AGENT_STATE.get('agents') or {}).items():
        last = float((a or {}).get('last_seen') or 0)
        if not last:
            continue
        age = now - last
        key = f"agent_offline:{name}"
        if age > 180:
            a['offline'] = True
            if now - float(notified.get(key) or 0) >= 1800:
                try:
                    notify(f"⚠️ انقطع اتصال الوكيل {name} عن الخادم المركزي منذ {int(age/60)} دقيقة. قد تكون أجهزة الفرع سليمة والمشكلة في اتصال الوكيل فقط.", 'agent_offline')
                    log_event(now, name, str((a or {}).get('remote_addr') or '-'), 'agent_offline')
                    notified[key] = now
                except Exception:
                    pass
        else:
            a['offline'] = False
            notified.pop(key, None)


def _safe_num(v, lo=None, hi=None):
    try:
        if v is None or v == "":
            return None
        n = float(v)
        if n != n or n in (float('inf'), float('-inf')):
            return None
        if lo is not None and n < lo:
            n = lo
        if hi is not None and n > hi:
            n = hi
        return n
    except Exception:
        return None


def _agent_host_metrics_latest(agent_name, limit=50):
    try:
        rows = db_exec(
            "SELECT ts,agent,hostname,ip,cpu_pct,mem_pct,mem_used_mb,mem_total_mb,"
            "disk_pct,disk_used_gb,disk_total_gb,uptime_sec,load1,details "
            "FROM agent_host_metrics WHERE agent=? ORDER BY ts DESC LIMIT ?",
            (agent_name, max(1, min(int(limit or 50), 200)))
        ) or []
    except Exception:
        return []
    latest = {}
    for r in rows:
        host = str(r[2] or r[3] or '').strip().lower()
        if not host or host in latest:
            continue
        details = {}
        try:
            details = json.loads(r[13] or '{}') if r[13] else {}
        except Exception:
            details = {}
        latest[host] = {
            "ts": r[0], "agent": r[1], "hostname": r[2], "ip": r[3],
            "cpu_pct": r[4], "mem_pct": r[5], "mem_used_mb": r[6], "mem_total_mb": r[7],
            "disk_pct": r[8], "disk_used_gb": r[9], "disk_total_gb": r[10],
            "uptime_sec": r[11], "load1": r[12], "details": details,
        }
    return list(latest.values())


def agents_host_metrics(agent="", hostname="", limit=100):
    try:
        limit = max(1, min(int(limit or 100), 500))
    except Exception:
        limit = 100
    where = []
    args = []
    if agent:
        where.append("agent=?")
        args.append(str(agent).strip()[:80])
    if hostname:
        h = str(hostname).strip()[:120].lower()
        where.append("(LOWER(hostname)=? OR LOWER(ip)=?)")
        args.extend([h, h])
    sql = ("SELECT ts,agent,hostname,ip,cpu_pct,mem_pct,mem_used_mb,mem_total_mb,"
           "disk_pct,disk_used_gb,disk_total_gb,uptime_sec,load1,details FROM agent_host_metrics")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(limit)
    try:
        rows = db_exec(sql, tuple(args)) or []
    except Exception as e:
        return {"ok": False, "error": str(e)[:200], "items": []}
    items = []
    for r in rows:
        details = {}
        try:
            details = json.loads(r[13] or '{}') if r[13] else {}
        except Exception:
            details = {}
        items.append({
            "ts": r[0], "agent": r[1], "hostname": r[2], "ip": r[3],
            "cpu_pct": r[4], "mem_pct": r[5], "mem_used_mb": r[6], "mem_total_mb": r[7],
            "disk_pct": r[8], "disk_used_gb": r[9], "disk_total_gb": r[10],
            "uptime_sec": r[11], "load1": r[12], "details": details,
        })
    return {"ok": True, "items": items, "count": len(items)}


def agent_ingest(req, data):
    cfg = (CFG.get('agents') or {}) if isinstance(CFG, dict) else {}
    if not cfg.get('enabled'):
        return {"ok": False, "error": "agents disabled"}, 403
    bound_name, mode, err = _agent_auth(req)
    if err is not None or mode == 'none':
        return {"ok": False, "error": "unauthorized"}, 401
    requested = str(data.get('agent') or req.headers.get('X-Nabd-Agent-Name') or '').strip()[:80]
    if mode == 'bound':
        if not bound_name:
            return {"ok": False, "error": "token not bound to agent"}, 403
        if requested and requested != bound_name:
            return {"ok": False, "error": "agent identity mismatch"}, 403
        agent_name = bound_name
    else:
        agent_name = requested or 'agent'
    items = data.get('devices') or data.get('results') or []
    if not isinstance(items, list):
        return {"ok": False, "error": "devices must be a list"}, 400
    host_metrics = data.get('host_metrics') or data.get('hosts') or []
    if host_metrics and not isinstance(host_metrics, list):
        host_metrics = []
    now = time.time()
    updated = 0
    unknown = []
    denied = []
    version = str(data.get('version') or req.headers.get('X-Nabd-Agent-Version') or '').strip()[:40]
    with LOCK:
        by_ip = {str(d.get('ip') or '').strip(): d for d in DEVS.values()}
        for it in items[:2000]:
            if not isinstance(it, dict):
                continue
            name = str(it.get('name') or '').strip()
            ip = str(it.get('ip') or '').strip()
            dev = DEVS.get(name) if name and name in DEVS else by_ip.get(ip)
            if not dev:
                unknown.append(name or ip)
                continue
            # ownership enforcement: device must be assigned to this agent
            dev_agent = str(dev.get('agent') or '').strip()
            if dev_agent != agent_name:
                denied.append(name or ip)
                continue
            up = bool(it.get('up')) if 'up' in it else str(it.get('status') or '').lower() in ('up', 'ok', 'online')
            rtt = it.get('rtt_ms')
            try:
                rtt = float(rtt) if rtt is not None else None
            except Exception:
                rtt = None
            dev['raw'] = 'up' if up else 'down'
            dev['eff'] = 'up' if up else 'down'
            dev['rtt'] = rtt
            dev['last_seen'] = now
            dev['agent'] = agent_name
            if up:
                dev['last_ok'] = now
            else:
                dev['last_fail'] = now
            updated += 1
    # store host metrics (CPU/RAM/Disk...) from full agent
    metrics_saved = 0
    metric_rows = []
    latest_by_host = {}
    for hm in (host_metrics or [])[:200]:
        if not isinstance(hm, dict):
            continue
        hostname = str(hm.get('hostname') or hm.get('name') or '').strip()[:120]
        hip = str(hm.get('ip') or '').strip()[:64]
        if not hostname and not hip:
            continue
        row = {
            "ts": now,
            "agent": agent_name,
            "hostname": hostname,
            "ip": hip,
            "cpu_pct": _safe_num(hm.get('cpu_pct'), 0, 100),
            "mem_pct": _safe_num(hm.get('mem_pct'), 0, 100),
            "mem_used_mb": _safe_num(hm.get('mem_used_mb'), 0, 10**9),
            "mem_total_mb": _safe_num(hm.get('mem_total_mb'), 0, 10**9),
            "disk_pct": _safe_num(hm.get('disk_pct'), 0, 100),
            "disk_used_gb": _safe_num(hm.get('disk_used_gb'), 0, 10**9),
            "disk_total_gb": _safe_num(hm.get('disk_total_gb'), 0, 10**9),
            "uptime_sec": _safe_num(hm.get('uptime_sec'), 0, 10**12),
            "load1": _safe_num(hm.get('load1'), 0, 10**6),
            "details": hm.get('details') if isinstance(hm.get('details'), dict) else {},
        }
        metric_rows.append(row)
        latest_by_host[(hostname or hip).lower()] = row
    if metric_rows:
        try:
            db_execmany(
                "INSERT INTO agent_host_metrics(ts,agent,hostname,ip,cpu_pct,mem_pct,mem_used_mb,mem_total_mb,disk_pct,disk_used_gb,disk_total_gb,uptime_sec,load1,details) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(
                    r["ts"], r["agent"], r["hostname"], r["ip"], r["cpu_pct"], r["mem_pct"],
                    r["mem_used_mb"], r["mem_total_mb"], r["disk_pct"], r["disk_used_gb"],
                    r["disk_total_gb"], r["uptime_sec"], r["load1"],
                    json.dumps(r.get("details") or {}, ensure_ascii=False)
                ) for r in metric_rows]
            )
            metrics_saved = len(metric_rows)
        except Exception as e:
            log(f"تعذر حفظ مقاييس الوكيل {agent_name}: {e}")
    prev = (AGENT_STATE.get('agents') or {}).get(agent_name) or {}
    AGENT_STATE.setdefault('agents', {})[agent_name] = {
        'last_seen': now,
        'updated': updated,
        'reported': len(items),
        'unknown': len(unknown),
        'denied': len(denied),
        'remote_addr': req.remote_addr,
        'version': version or prev.get('version') or '',
        'name': agent_name,
        'first_seen': prev.get('first_seen') or now,
        'auth_mode': mode,
        'host_metrics_count': metrics_saved or int(prev.get('host_metrics_count') or 0),
        'host_metrics_latest': latest_by_host,
        'host_metrics_at': now if metrics_saved else prev.get('host_metrics_at'),
    }
    AGENT_STATE['last'] = now
    try:
        bump_status()
    except Exception:
        pass
    return {
        "ok": True, "agent": agent_name, "updated": updated,
        "unknown": unknown[:20], "denied": denied[:20],
        "host_metrics_saved": metrics_saved,
        "auth_mode": mode
    }


def topology_discover():
    try:
        from backend.services import topology as _topology_svc
        _topology_svc.configure(cfg=CFG, runtime=RUNTIME)
        with LOCK:
            devs = [dict(d) for d in DEVS.values()]
        return _topology_svc.discover_topology(devs)
    except Exception as e:
        return {"ok": False, "error": str(e)[:300], "links": []}


def topology_status():
    from backend.services import topology as _topology_svc
    st = dict(getattr(_topology_svc, 'STATE', {}) or {})
    st["ok"] = True
    return st


def topology_apply_links(links, dry_run=False):
    if not isinstance(links, list):
        return {"ok": False, "error": "links must be a list"}
    changes = []
    skipped = []
    with LOCK:
        for link in links[:500]:
            if not isinstance(link, dict):
                continue
            child = str(link.get('suggest_child') or link.get('remote_name') or '').strip()
            parent = str(link.get('suggest_parent') or link.get('local_name') or '').strip()
            parent_port = str(link.get('local_port') or '').strip()
            if not child or not parent or child not in DEVS or parent not in DEVS:
                skipped.append({"child": child, "parent": parent, "reason": "not_found"})
                continue
            if child == parent:
                skipped.append({"child": child, "parent": parent, "reason": "self"})
                continue
            dev = DEVS[child]
            cur_parent = str(dev.get('parent') or '').strip()
            cur_port = str(dev.get('parent_port') or '').strip()
            force = bool(link.get('force'))
            if cur_parent and cur_parent != parent and not force:
                skipped.append({"child": child, "parent": parent, "reason": "parent_exists"})
                continue
            if cur_parent == parent and cur_port == parent_port:
                continue
            changes.append({"child": child, "old_parent": cur_parent, "new_parent": parent,
                            "old_port": cur_port, "new_port": parent_port})
            if not dry_run:
                dev['parent'] = parent
                if parent_port:
                    dev['parent_port'] = parent_port
        if changes and not dry_run:
            with CSV_LOCK:
                rows, fields = _read_csv_rows()
                by_name = {str(r.get('name') or '').strip(): r for r in rows}
                changed_set = {c['child'] for c in changes}
                for child in changed_set:
                    dev = DEVS.get(child)
                    row = by_name.get(child)
                    if not dev:
                        continue
                    if row is None:
                        row = {k: '' for k in (fields or list(CSV_FIELDS))}
                        row['name'] = dev.get('name','')
                        row['ip'] = dev.get('ip','')
                        row['kind'] = dev.get('kind','')
                        rows.append(row)
                        by_name[child] = row
                    row['parent'] = dev.get('parent','') or ''
                    row['parent_port'] = dev.get('parent_port','') or ''
                _write_csv_rows(rows, fields)
    return {"ok": True, "changes": changes, "skipped": skipped[:100], "applied": 0 if dry_run else len(changes), "dry_run": dry_run}

def expiry_monitor_status():
    em = (CFG.get('expiry_monitor') or {}) if isinstance(CFG, dict) else {}
    return {
        'ok': True,
        'enabled': bool(em.get('enabled')),
        'interval_hours': em.get('interval_hours', 12),
        'warn_days': em.get('warn_days', [30, 7]),
        'last': EXPIRY_STATE.get('last'),
        'items': EXPIRY_STATE.get('items') or [],
    }

SERVICE_QUALITY_STATE = {"last": 0.0, "items": []}
SSH_MONITOR_STATE = {"last": 0.0, "items": [], "last_error": "", "targets": 0, "running": False}


def _http_check(url, timeout=5):
    started = time.time()
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True,
                         headers={"User-Agent": "Nabd-Monitor/2.7"})
        ms = round((time.time() - started) * 1000, 1)
        ok = 200 <= int(r.status_code) < 400
        return ok, ms, int(r.status_code), ""
    except Exception as e:
        ms = round((time.time() - started) * 1000, 1)
        return False, ms, 0, str(e)[:200]


def _probe_host_loss_jitter(host, count=4, timeout=1.0, port=53):
    """قياس فقدان الحزم والتذبذب عبر TCP connect متكرر (مناسب لخوادم DNS/إنترنت)."""
    rtts = []
    lost = 0
    for _ in range(max(1, count)):
        t0 = time.time()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                rtts.append((time.time() - t0) * 1000)
        except Exception:
            # جرّب منفذاً بديلاً شائعاً قبل اعتبارها خسارة
            try:
                with socket.create_connection((host, 443), timeout=timeout):
                    rtts.append((time.time() - t0) * 1000)
            except Exception:
                lost += 1
    total = max(1, count)
    loss_pct = round((lost / total) * 100, 1)
    avg = round(sum(rtts) / len(rtts), 1) if rtts else None
    jitter = 0.0
    if len(rtts) > 1:
        jitter = round(sum(abs(rtts[i] - rtts[i-1]) for i in range(1, len(rtts))) / (len(rtts)-1), 1)
    return (len(rtts) > 0), avg, loss_pct, jitter


def _http_fetch_text(url, timeout=5, max_bytes=65536, method="GET"):
    t0 = time.time()
    status = None
    body = ""
    err = ""
    try:
        verb = str(method or "GET").strip().upper()
        if verb not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
            verb = "GET"
        r = requests.request(verb, url, timeout=timeout, allow_redirects=True,
                             headers={"User-Agent": "Nabd-Monitor/2.7"}, stream=True)
        status = int(getattr(r, "status_code", 0) or 0)
        raw = b""
        try:
            for chunk in r.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                raw += chunk
                if len(raw) >= max_bytes:
                    raw = raw[:max_bytes]
                    break
        finally:
            try:
                r.close()
            except Exception:
                pass
        charset = getattr(r, "encoding", None) or "utf-8"
        try:
            body = raw.decode(charset, errors="replace")
        except Exception:
            body = raw.decode("utf-8", errors="replace")
    except Exception as e:
        err = str(e)[:160]
        ms = round((time.time() - t0) * 1000, 1)
        return status, body, ms, err
    ms = round((time.time() - t0) * 1000, 1)
    return status, body, ms, err


def _redis_ping(host, port=6379, timeout=3):
    t0 = time.time()
    detail = ""
    ok = False
    try:
        with socket.create_connection((host, int(port or 6379)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            data = b""
            while b"\n" not in data and len(data) < 256:
                chunk = sock.recv(256)
                if not chunk:
                    break
                data += chunk
        txt = data.decode("utf-8", errors="replace").strip()
        if txt.startswith("+PONG"):
            ok = True
            detail = "PONG"
        elif txt.startswith("-NOAUTH"):
            # server is reachable and is Redis; auth required but service is up
            ok = True
            detail = "Redis reachable (NOAUTH)"
        elif txt:
            # some response means redis spoke
            ok = True
            detail = txt[:80]
        else:
            detail = "no response"
    except Exception as e:
        detail = str(e)[:160]
    ms = round((time.time() - t0) * 1000, 1)
    return ok, ms, detail


def _mysql_greeting(host, port=3306, timeout=3):
    t0 = time.time()
    detail = ""
    ok = False
    try:
        with socket.create_connection((host, int(port or 3306)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = b""
            while len(data) < 5:
                chunk = sock.recv(256)
                if not chunk:
                    break
                data += chunk
        if len(data) >= 5:
            pkt_len = data[0] + (data[1] << 8) + (data[2] << 16)
            pkt_no = data[3]
            proto = data[4]
            if pkt_len > 0 and pkt_no == 0 and proto in (10, 9):
                ok = True
                # try to extract server version string (null-terminated after protocol byte)
                ver = ""
                rest = data[5:]
                nul = rest.find(b"\x00")
                if nul >= 0:
                    ver = rest[:nul].decode("utf-8", errors="replace")[:60]
                detail = f"MySQL greeting v{ver}" if ver else "MySQL greeting"
            elif pkt_no == 0 and proto == 0xFF:
                # error packet but service responded
                ok = True
                detail = "MySQL error response (service reachable)"
            else:
                detail = f"unexpected packet ({len(data)} bytes)"
        else:
            detail = "no greeting"
    except Exception as e:
        detail = str(e)[:160]
    ms = round((time.time() - t0) * 1000, 1)
    return ok, ms, detail


def _postgres_probe(host, port=5432, timeout=3):
    t0 = time.time()
    detail = ""
    ok = False
    try:
        with socket.create_connection((host, int(port or 5432)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # SSLRequest message: int32 len=8, int32 code=80877103
            sock.sendall(b"\x00\x00\x00\x08\x04\xd2\x16/")
            resp = sock.recv(1)
        if resp in (b"S", b"N"):
            ok = True
            detail = "PostgreSQL responding (SSL " + ("supported" if resp == b"S" else "not supported") + ")"
        elif resp:
            ok = True
            detail = f"PostgreSQL responded ({resp[:1]!r})"
        else:
            detail = "no response"
    except Exception as e:
        detail = str(e)[:160]
    ms = round((time.time() - t0) * 1000, 1)
    return ok, ms, detail


def check_service_quality(force=False):
    svc = (CFG.get("service_monitor") or {}) if isinstance(CFG, dict) else {}
    if not svc.get("enabled", True):
        SERVICE_QUALITY_STATE["items"] = []
        return []
    now = time.time()
    interval = _as_int(svc.get("interval_seconds", 60), 60, 15)
    if not force and now - float(SERVICE_QUALITY_STATE.get("last") or 0) < interval:
        return SERVICE_QUALITY_STATE.get("items") or []
    SERVICE_QUALITY_STATE["last"] = now

    items = []
    loss_warn = _as_range(svc.get("loss_warn_pct", 20), 20, 1, 100)
    jitter_warn = _as_range(svc.get("jitter_warn_ms", 30), 30, 1, 10000)
    http_timeout = _as_range(svc.get("http_timeout", 5), 5, 1, 30)

    for t in (svc.get("ping_targets") or []):
        name = str(t.get("name") or t.get("host") or "").strip()
        host = str(t.get("host") or "").strip()
        if not host:
            continue
        up, rtt, loss, jitter = _probe_host_loss_jitter(host, count=4, timeout=1.0, port=53)
        ok = bool(up) and float(loss) < 100
        status = "ok"
        if not ok:
            status = "down"
        elif float(loss) >= loss_warn or float(jitter or 0) >= jitter_warn:
            status = "warn"
        items.append({
            "ts": now, "target": name, "host": host, "kind": "ping",
            "ok": ok, "latency_ms": rtt, "loss_pct": loss, "jitter_ms": jitter,
            "status_code": None, "status": status,
            "detail": "فقدان حزم" if float(loss) > 0 else ("تذبذب عالٍ" if float(jitter or 0) >= jitter_warn else ""),
        })

    for t in (svc.get("http_targets") or []):
        name = str(t.get("name") or t.get("url") or "").strip()
        url = str(t.get("url") or "").strip()
        if not url:
            continue
        ok, ms, code, err = _http_check(url, timeout=http_timeout)
        status = "ok" if ok else "down"
        detail = err if err else ("" if ok else f"HTTP {code}")
        items.append({
            "ts": now, "target": name, "host": url, "kind": "http",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": code, "status": status,
            "detail": detail,
        })

    dns_timeout = _as_range(svc.get("dns_timeout", 3), 3, 1, 30)
    for t in (svc.get("dns_targets") or []):
        name = str(t.get("name") or t.get("query") or "").strip()
        query = str(t.get("query") or t.get("host") or "").strip()
        expect = str(t.get("expect") or "").strip()
        if not query:
            continue
        t0 = time.time()
        ok = False
        detail = ""
        addr = None
        try:
            old_to = socket.getdefaulttimeout()
            socket.setdefaulttimeout(dns_timeout)
            try:
                addr = socket.gethostbyname(query)
            finally:
                socket.setdefaulttimeout(old_to)
            ok = True
            detail = addr or "resolved"
            if expect and expect not in str(addr):
                ok = False
                detail = f"resolved {addr}, expected {expect}"
        except Exception as e:
            detail = str(e)[:120]
        ms = round((time.time() - t0) * 1000, 1)
        items.append({
            "ts": now, "target": name, "host": query, "kind": "dns",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail,
        })

    rtsp_timeout = _as_range(svc.get("rtsp_timeout", 4), 4, 1, 30)
    for t in (svc.get("rtsp_targets") or []):
        name = str(t.get("name") or t.get("url") or "").strip()
        url = str(t.get("url") or "").strip()
        if not url:
            continue
        t0 = time.time()
        ok = False
        code = None
        detail = ""
        try:
            from urllib.parse import urlparse
            u = urlparse(url)
            host = u.hostname or ''
            port = u.port or 554
            path = u.path or '/'
            if u.query:
                path += '?' + u.query
            req = (f"OPTIONS {url} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Nabd\r\n\r\n").encode('utf-8')
            with socket.create_connection((host, port), timeout=rtsp_timeout) as sock:
                sock.settimeout(rtsp_timeout)
                sock.sendall(req)
                data = b''
                while b"\r\n\r\n" not in data and len(data) < 8192:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            text = data.decode('utf-8', errors='replace')
            m = re.search(r"RTSP/\d+\.\d+\s+(\d+)", text)
            if m:
                code = int(m.group(1))
                ok = 200 <= code < 400
                detail = f"RTSP {code}"
            else:
                detail = 'no RTSP response'
        except Exception as e:
            detail = str(e)[:120]
        ms = round((time.time() - t0) * 1000, 1)
        items.append({
            "ts": now, "target": name, "host": url, "kind": "rtsp",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": code, "status": "ok" if ok else "down",
            "detail": detail,
        })

    tcp_timeout = _as_range(svc.get("tcp_timeout", 3), 3, 1, 30)
    for t in (svc.get("tcp_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 0), 0, 0)
        if not host or port <= 0:
            continue
        if not name:
            name = f"{host}:{port}"
        t0 = time.time()
        ok = False
        detail = ""
        try:
            with socket.create_connection((host, port), timeout=tcp_timeout):
                ok = True
                detail = f"TCP {port} open"
        except Exception as e:
            detail = str(e)[:120]
        ms = round((time.time() - t0) * 1000, 1)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "tcp",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail,
        })

    smtp_timeout = _as_range(svc.get("smtp_timeout", 5), 5, 1, 30)
    for t in (svc.get("smtp_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 25), 25, 1)
        use_tls = bool(t.get("tls", False))
        use_starttls = bool(t.get("starttls", False))
        if not host:
            continue
        if not name:
            name = f"SMTP {host}:{port}"
        t0 = time.time()
        ok = False
        code = None
        detail = ""
        smtp = None
        try:
            import smtplib
            smtp = smtplib.SMTP_SSL(host=host, port=port, timeout=smtp_timeout) if use_tls else smtplib.SMTP(host=host, port=port, timeout=smtp_timeout)
            smtp.ehlo_or_helo_if_needed()
            if (not use_tls) and use_starttls:
                smtp.starttls()
                smtp.ehlo()
            code, msg = smtp.noop()
            code = int(code) if code is not None else None
            if code and 200 <= code < 400:
                ok = True
                detail = f"SMTP {code}"
            else:
                # some servers reject NOOP but connection/banner was fine; try banner fallback
                ok = True if code is None else False
                detail = f"SMTP {code}" if code is not None else "SMTP connected"
            try:
                smtp.quit()
            except Exception:
                try: smtp.close()
                except Exception: pass
            smtp = None
        except Exception as e:
            detail = str(e)[:160]
        finally:
            if smtp is not None:
                try: smtp.close()
                except Exception: pass
        ms = round((time.time() - t0) * 1000, 1)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "smtp",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": code, "status": "ok" if ok else "down",
            "detail": detail,
        })

    # Web keyword checks (HTTP GET + keyword present/absent)
    for t in (svc.get("web_keyword_targets") or []):
        name = str(t.get("name") or t.get("url") or "").strip()
        url = str(t.get("url") or "").strip()
        keyword = str(t.get("keyword") or t.get("contains") or "").strip()
        expect_absent = bool(t.get("expect_absent", False))
        if not url or not keyword:
            continue
        status, body, ms, err = _http_fetch_text(url, timeout=http_timeout)
        has_kw = keyword.lower() in (body or "").lower()
        http_ok = status is not None and 200 <= int(status) < 400
        if expect_absent:
            ok = http_ok and (not has_kw)
            detail = err or (f"HTTP {status}; keyword absent" if ok else (f"HTTP {status}; keyword found" if has_kw else f"HTTP {status}"))
        else:
            ok = http_ok and has_kw
            detail = err or (f"HTTP {status}; keyword found" if ok else (f"HTTP {status}; keyword missing" if http_ok else f"HTTP {status}"))
        items.append({
            "ts": now, "target": name, "host": url, "kind": "web_keyword",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": status, "status": "ok" if ok else "down",
            "detail": detail[:300],
        })

    # API checks (status/keyword/json key)
    for t in (svc.get("api_targets") or []):
        name = str(t.get("name") or t.get("url") or "").strip()
        url = str(t.get("url") or "").strip()
        method = str(t.get("method") or "GET").strip().upper() or "GET"
        expect_status = _as_int(t.get("expect_status", 200), 200, 100)
        keyword = str(t.get("keyword") or t.get("contains") or "").strip()
        json_key = str(t.get("json_key") or "").strip()
        if not url:
            continue
        status, body, ms, err = _http_fetch_text(url, timeout=http_timeout, method=method)
        ok = status is not None and int(status) == int(expect_status)
        detail_parts = []
        if status is not None:
            detail_parts.append(f"HTTP {status}")
        if err and status is None:
            detail_parts.append(err)
        if ok and keyword:
            has_kw = keyword.lower() in (body or "").lower()
            ok = ok and has_kw
            detail_parts.append("keyword ok" if has_kw else "keyword missing")
        if ok and json_key:
            found_key = False
            try:
                obj = json.loads(body or "{}")
                cur = obj
                found_key = True
                for part in [p for p in json_key.split('.') if p.strip()]:
                    if isinstance(cur, dict) and part in cur:
                        cur = cur[part]
                    elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                        cur = cur[int(part)]
                    else:
                        found_key = False
                        break
            except Exception:
                found_key = False
            ok = ok and found_key
            detail_parts.append(f"json:{json_key} ok" if found_key else f"json:{json_key} missing")
        items.append({
            "ts": now, "target": name, "host": url, "kind": "api",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": status, "status": "ok" if ok else "down",
            "detail": ("; ".join(detail_parts) or detail or "ok")[:300],
        })

    # Redis PING checks
    for t in (svc.get("redis_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 6379), 6379, 1)
        if not host:
            continue
        if not name:
            name = f"Redis {host}:{port}"
        ok, ms, detail = _redis_ping(host, port=port, timeout=tcp_timeout)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "redis",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail[:300],
        })

    # PostgreSQL protocol probe checks (no credentials)
    for t in (svc.get("postgres_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 5432), 5432, 1)
        if not host:
            continue
        if not name:
            name = f"PostgreSQL {host}:{port}"
        ok, ms, detail = _postgres_probe(host, port=port, timeout=tcp_timeout)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "postgres",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail[:300],
        })

    # MySQL greeting checks (no credentials)
    for t in (svc.get("mysql_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 3306), 3306, 1)
        if not host:
            continue
        if not name:
            name = f"MySQL {host}:{port}"
        ok, ms, detail = _mysql_greeting(host, port=port, timeout=tcp_timeout)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "mysql",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail[:300],
        })

    # Virtualization / Cloud monitors (HTTP API probes; Hyper-V local PowerShell probe)
    vmcfg = (CFG.get('virtualization_monitor') or {}) if isinstance(CFG, dict) else {}
    if vmcfg.get('enabled'):
        vm_timeout = _as_range(vmcfg.get('timeout', 8), 8, 2, 30)
        for t in (vmcfg.get('targets') or []):
            provider = str((t or {}).get('provider') or 'custom').strip().lower() or 'custom'
            name = str((t or {}).get('name') or provider).strip() or provider
            url = str((t or {}).get('url') or '').strip()
            token = str((t or {}).get('token') or '')
            expect_status = _as_int((t or {}).get('expect_status', 200), 200, 100)
            json_key = str((t or {}).get('json_key') or '').strip()
            ok = False
            ms = None
            status = None
            detail = ''
            if provider == 'hyperv' and not url:
                # local Hyper-V probe (Windows only, opt-in via config)
                t0 = time.time()
                try:
                    if os.name != 'nt':
                        detail = 'Hyper-V probe requires Windows'
                    else:
                        ps = shutil.which('powershell') or shutil.which('pwsh')
                        if not ps:
                            detail = 'PowerShell not found'
                        else:
                            cmd = [ps, '-NoProfile', '-NonInteractive', '-Command',
                                   'try { $vms = Get-VM -ErrorAction Stop; $o = $vms | Select-Object -First 20 Name,State; $o | ConvertTo-Json -Compress } catch { Write-Output ("__ERR__" + $_.Exception.Message) }']
                            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=vm_timeout, shell=False)
                            out = (proc.stdout or '').strip()
                            err = (proc.stderr or '').strip()
                            if out.startswith('__ERR__'):
                                detail = out[7:][:200]
                            elif proc.returncode == 0:
                                ok = True
                                detail = ('Hyper-V OK' + (': ' + out[:160] if out and out != 'null' else ''))
                            else:
                                detail = (err or out or f'exit {proc.returncode}')[:200]
                except Exception as e:
                    detail = str(e)[:200]
                ms = round((time.time() - t0) * 1000, 1)
            elif url:
                t0 = time.time()
                try:
                    headers = {"User-Agent": "Nabd-Monitor/2.7"}
                    if token:
                        headers["Authorization"] = "Bearer " + token
                    r = requests.get(url, timeout=vm_timeout, allow_redirects=True, headers=headers, stream=True)
                    status = int(getattr(r, 'status_code', 0) or 0)
                    raw = b''
                    try:
                        for chunk in r.iter_content(chunk_size=8192):
                            if not chunk: continue
                            raw += chunk
                            if len(raw) >= 65536:
                                raw = raw[:65536]
                                break
                    finally:
                        try: r.close()
                        except Exception: pass
                    body = raw.decode(getattr(r,'encoding',None) or 'utf-8', errors='replace')
                    ok = (status == expect_status)
                    detail = f"HTTP {status}"
                    if ok and json_key:
                        found_key = False
                        try:
                            obj = json.loads(body or '{}')
                            cur = obj
                            found_key = True
                            for part in [p for p in json_key.split('.') if p.strip()]:
                                if isinstance(cur, dict) and part in cur:
                                    cur = cur[part]
                                elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                                    cur = cur[int(part)]
                                else:
                                    found_key = False
                                    break
                        except Exception:
                            found_key = False
                        ok = ok and found_key
                        detail += f"; json:{json_key} {'ok' if found_key else 'missing'}"
                except Exception as e:
                    detail = str(e)[:200]
                ms = round((time.time() - t0) * 1000, 1)
            else:
                detail = 'missing url'
                ms = 0.0
            items.append({
                "ts": now, "target": name, "host": url or provider, "kind": provider,
                "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
                "jitter_ms": None, "status_code": status, "status": "ok" if ok else "down",
                "detail": detail[:300],
            })

    # store history + latest
    SERVICE_QUALITY_STATE["items"] = items
    for it in items:
        try:
            db_exec("INSERT INTO service_quality(ts,target,kind,ok,latency_ms,loss_pct,jitter_ms,status_code,detail) VALUES (?,?,?,?,?,?,?,?,?)",
                    (it["ts"], it["target"], it["kind"], 1 if it["ok"] else 0,
                     it.get("latency_ms"), it.get("loss_pct"), it.get("jitter_ms"),
                     it.get("status_code"), (it.get("detail") or "")[:300]))
        except Exception:
            pass
        # alert on state changes with cooldown
        key = f"svc:{it['kind']}:{it['target']}"
        prev = (SERVICE_QUALITY_STATE.setdefault("alerts", {})).get(key)
        bad = it["status"] in ("down", "warn")
        if bad and (prev is None or now - prev >= 300):
            kind = "service_down" if it["status"] == "down" else "service_degraded"
            if it["kind"] == "ping":
                msg = f"⚠️ جودة الاتصال متدهورة: {it['target']} ({it['host']})\nالفقدان: {it.get('loss_pct')}% | jitter: {it.get('jitter_ms')}ms | RTT: {it.get('latency_ms')}ms"
            elif it["kind"] == "http":
                msg = f"⚠️ فحص HTTP فشل: {it['target']}\nURL: {it['host']}\nالحالة: {it.get('status_code') or it.get('detail')}"
            elif it["kind"] == "dns":
                msg = f"⚠️ فحص DNS فشل: {it['target']}\nQuery: {it['host']}\nالتفاصيل: {it.get('detail') or 'فشل الحل'}"
            elif it["kind"] == "rtsp":
                msg = f"⚠️ فشل فحص RTSP: {it['target']}\nURL: {it['host']}\nالتفاصيل: {it.get('status_code') or it.get('detail')}"
            elif it["kind"] == "web_keyword":
                msg = f"⚠️ فشل فحص خدمة ويب/HTTP: {it['target']}\nURL: {it['host']}\nالتفاصيل: {it.get('detail') or it.get('status_code') or ''}"
            elif it["kind"] == "api":
                msg = f"⚠️ فشل فحص API: {it['target']}\nURL: {it['host']}\nالتفاصيل: {it.get('detail') or it.get('status_code') or ''}"
            elif it["kind"] == "redis":
                msg = f"⚠️ فشل فحص Redis: {it['target']} ({it['host']})\n{it.get('detail') or ''}"
            elif it["kind"] == "postgres":
                msg = f"⚠️ فشل فحص PostgreSQL: {it['target']} ({it['host']})\n{it.get('detail') or ''}"
            elif it["kind"] == "mysql":
                msg = f"⚠️ فشل فحص MySQL: {it['target']} ({it['host']})\n{it.get('detail') or ''}"
            else:
                msg = f"⚠️ فشل فحص خدمة: {it['target']} ({it['host']})\n{it.get('detail') or ''}"
            try:
                notify(msg, "internet")
                log_event(now, it["target"], it["host"], kind)
            except Exception:
                pass
            SERVICE_QUALITY_STATE["alerts"][key] = now
        elif not bad and prev:
            # recovered - allow future alerts
            SERVICE_QUALITY_STATE["alerts"].pop(key, None)

    # prune old rows occasionally
    try:
        cutoff = now - 7 * 86400
        db_exec("DELETE FROM service_quality WHERE ts < ?", (cutoff,))
    except Exception:
        pass
    return items


def _parse_ssh_metrics_output(text):
    out = {}
    details = {}
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or '=' not in line:
            continue
        k, v = line.split('=', 1)
        k = k.strip().lower()
        v = v.strip()
        if k in ('hostname', 'ip', 'disk_path'):
            out[k] = v[:120]
        elif k in ('uptime_sec',):
            try: out[k] = float(v)
            except Exception: pass
        elif k in ('cpu_pct', 'mem_pct', 'mem_used_mb', 'mem_total_mb', 'disk_pct', 'disk_used_gb', 'disk_total_gb', 'load1'):
            try: out[k] = float(v)
            except Exception: pass
        elif k == 'top':
            procs = []
            for part in v.split(';'):
                part = part.strip()
                if not part:
                    continue
                cols = [x.strip() for x in part.split('|')]
                if not cols:
                    continue
                name = cols[0][:80]
                if not name:
                    continue
                item = {'name': name}
                if len(cols) > 1 and cols[1].isdigit(): item['pid'] = int(cols[1])
                if len(cols) > 2:
                    try: item['cpu_pct'] = float(cols[2])
                    except Exception: pass
                if len(cols) > 3:
                    try: item['mem_pct'] = float(cols[3])
                    except Exception: pass
                procs.append(item)
            details['top_processes'] = procs[:5]
        elif k == 'services':
            svcs = []
            for part in v.split(';'):
                part = part.strip()
                if not part:
                    continue
                cols = [x.strip() for x in part.split('|')]
                if not cols:
                    continue
                nm = cols[0][:120]
                if not nm:
                    continue
                st = (cols[1] if len(cols) > 1 else 'unknown')[:40].lower()
                sub = (cols[2] if len(cols) > 2 else '')[:40].lower()
                svcs.append({'name': nm, 'status': st or 'unknown', 'sub': sub, 'manager': 'systemd'})
            details['services'] = svcs[:20]
    if details:
        out['details'] = details
    return out


def _build_ssh_metrics_command(services):
    svcs = []
    for s in (services or []):
        name = _safe_name(str(s or '').strip())
        if name:
            svcs.append(name)
    svc_list = ' '.join(svcs)
    lines = [
        "set +e",
        "echo HOSTNAME=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)",
        "IP=$(hostname -I 2>/dev/null | awk '{print $1}')",
        "if [ -z \"$IP\" ]; then IP=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"src\"){print $(i+1); exit}}'); fi",
        "echo IP=$IP",
        "UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)",
        "echo UPTIME_SEC=${UP:-}",
        "L1=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null)",
        "echo LOAD1=${L1:-}",
        "read cpu user nice system idle iowait irq softirq steal guest guest_nice < /proc/stat 2>/dev/null",
        "total1=$((user+nice+system+idle+iowait+irq+softirq+steal))",
        "idle1=$((idle+iowait))",
        "sleep 1",
        "read cpu2 user2 nice2 system2 idle2 iowait2 irq2 softirq2 steal2 guest2 guest_nice2 < /proc/stat 2>/dev/null",
        "total2=$((user2+nice2+system2+idle2+iowait2+irq2+softirq2+steal2))",
        "idle2=$((idle2+iowait2))",
        "dt=$((total2-total1)); di=$((idle2-idle1))",
        "if [ ${dt:-0} -gt 0 ]; then cpu=$(awk -v dt=\"$dt\" -v di=\"$di\" 'BEGIN{printf \"%.1f\", (1-(di/dt))*100}'); else cpu=''; fi",
        "echo CPU_PCT=${cpu}",
        "mem_total=$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null)",
        "mem_avail=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null)",
        "if [ -n \"$mem_total\" ] && [ -n \"$mem_avail\" ]; then mem_used=$((mem_total-mem_avail)); mem_pct=$(awk -v u=\"$mem_used\" -v t=\"$mem_total\" 'BEGIN{if(t>0) printf \"%.1f\", (u/t)*100}'); echo MEM_TOTAL_MB=$(awk -v t=\"$mem_total\" 'BEGIN{printf \"%.1f\", t/1024}'); echo MEM_USED_MB=$(awk -v u=\"$mem_used\" 'BEGIN{printf \"%.1f\", u/1024}'); echo MEM_PCT=$mem_pct; fi",
        "disk_line=$(df -P -B1 / 2>/dev/null | tail -n 1)",
        "if [ -n \"$disk_line\" ]; then dtotal=$(echo \"$disk_line\" | awk '{print $2}'); dused=$(echo \"$disk_line\" | awk '{print $3}'); dpct=$(echo \"$disk_line\" | awk '{gsub(/%/,\"\",$5); print $5}'); echo DISK_PATH=/; echo DISK_TOTAL_GB=$(awk -v t=\"$dtotal\" 'BEGIN{printf \"%.2f\", t/1024/1024/1024}'); echo DISK_USED_GB=$(awk -v u=\"$dused\" 'BEGIN{printf \"%.2f\", u/1024/1024/1024}'); echo DISK_PCT=$dpct; fi",
        "TOP=$(ps -eo comm=,pid=,%cpu=,%mem= --sort=-%cpu 2>/dev/null | head -n 5 | awk '{name=$1; pid=$2; cpu=$3; mem=$4; gsub(/;/,\",\",name); printf \"%s|%s|%s|%s;\", name,pid,cpu,mem }')",
        "echo TOP=${TOP}",
        "SVCS=\"\"; for s in %s; do st=$(systemctl is-active \"$s\" 2>/dev/null || echo unknown); sub=$(systemctl show \"$s\" -p SubState --value 2>/dev/null || true); SVCS=\"${SVCS}${s}|${st}|${sub};\"; done; echo SERVICES=${SVCS}" % (svc_list,),
    ]
    return "sh -lc '" + "; ".join(l.replace("'", "'\"'\"'") for l in lines) + "'"


def check_ssh_host_metrics(force=False):
    cfg = (CFG.get('ssh_monitor') or {}) if isinstance(CFG, dict) else {}
    if not cfg.get('enabled'):
        SSH_MONITOR_STATE.update({"last": time.time(), "items": [], "targets": 0, "last_error": "", "running": False})
        return []
    if SSH_MONITOR_STATE.get('running'):
        return SSH_MONITOR_STATE.get('items') or []
    now = time.time()
    interval = _as_int(cfg.get('interval_seconds', 60), 60, 15)
    if not force and now - float(SSH_MONITOR_STATE.get('last') or 0) < interval:
        return SSH_MONITOR_STATE.get('items') or []
    SSH_MONITOR_STATE['running'] = True
    SSH_MONITOR_STATE['last'] = now
    items = []
    targets = (cfg.get('targets') or [])[: _as_int(cfg.get('max_hosts_per_cycle', 20), 20, 1)]
    try:
        from backend.services.ssh_policy import SSHPolicyError, configure_paramiko, resolve_policy
        import paramiko  # type: ignore
    except Exception as e:
        SSH_MONITOR_STATE.update({"items": [], "targets": len(targets), "last_error": f"ssh unavailable: {e}" , "running": False})
        return []
    global_policy = resolve_policy(cfg, default_strict=True)
    for t in targets:
        name = str((t or {}).get('name') or (t or {}).get('host') or 'ssh-host').strip()[:120]
        host = str((t or {}).get('host') or '').strip()
        user = str((t or {}).get('user') or '').strip()
        password = str((t or {}).get('password') or '')
        port = _as_int((t or {}).get('port', 22), 22, 1)
        agent_name = str((t or {}).get('agent') or 'ssh-monitor').strip()[:80] or 'ssh-monitor'
        services = (t or {}).get('services') or []
        rec = {"ts": now, "name": name, "host": host, "ok": False, "detail": "", "agent": agent_name}
        if not host or not user:
            rec['detail'] = 'missing host/user'
            items.append(rec)
            continue
        policy = resolve_policy({
            'user': user,
            'password': password,
            'port': port,
            'timeout': _as_int(cfg.get('timeout', 10), 10, 3),
            'strict_host_key': bool(cfg.get('strict_host_key', True)),
            'known_hosts': str(cfg.get('known_hosts') or ''),
            'allow_insecure_host_key': bool(cfg.get('allow_insecure_host_key', False)),
        }, default_strict=True)
        if not policy.known_hosts:
            policy.known_hosts = global_policy.known_hosts
        client = paramiko.SSHClient()
        try:
            configure_paramiko(client, policy, paramiko)
            client.connect(host, port=policy.port, username=policy.user, password=policy.password,
                           timeout=policy.timeout, auth_timeout=policy.timeout, banner_timeout=policy.timeout,
                           allow_agent=False, look_for_keys=False)
            cmd = _build_ssh_metrics_command(services)
            _stdin, stdout, stderr = client.exec_command(cmd, timeout=policy.timeout + 10)
            out = stdout.read().decode('utf-8', errors='replace')
            err = stderr.read().decode('utf-8', errors='replace')
            exit_status = stdout.channel.recv_exit_status()
            if exit_status != 0 and not out.strip():
                raise RuntimeError((err or f'ssh exit {exit_status}').strip()[:240])
            parsed = _parse_ssh_metrics_output(out)
            details = parsed.get('details') if isinstance(parsed.get('details'), dict) else {}
            details['source'] = 'ssh'
            details['target'] = name
            row = {
                'ts': now,
                'agent': agent_name,
                'hostname': str(parsed.get('hostname') or name)[:120],
                'ip': str(parsed.get('ip') or host)[:64],
                'cpu_pct': _safe_num(parsed.get('cpu_pct'), 0, 100),
                'mem_pct': _safe_num(parsed.get('mem_pct'), 0, 100),
                'mem_used_mb': _safe_num(parsed.get('mem_used_mb'), 0, 10**9),
                'mem_total_mb': _safe_num(parsed.get('mem_total_mb'), 0, 10**9),
                'disk_pct': _safe_num(parsed.get('disk_pct'), 0, 100),
                'disk_used_gb': _safe_num(parsed.get('disk_used_gb'), 0, 10**9),
                'disk_total_gb': _safe_num(parsed.get('disk_total_gb'), 0, 10**9),
                'uptime_sec': _safe_num(parsed.get('uptime_sec'), 0, 10**12),
                'load1': _safe_num(parsed.get('load1'), 0, 10**6),
                'details': details,
            }
            db_exec(
                "INSERT INTO agent_host_metrics(ts,agent,hostname,ip,cpu_pct,mem_pct,mem_used_mb,mem_total_mb,disk_pct,disk_used_gb,disk_total_gb,uptime_sec,load1,details) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (row['ts'], row['agent'], row['hostname'], row['ip'], row['cpu_pct'], row['mem_pct'], row['mem_used_mb'], row['mem_total_mb'], row['disk_pct'], row['disk_used_gb'], row['disk_total_gb'], row['uptime_sec'], row['load1'], json.dumps(row['details'], ensure_ascii=False))
            )
            prev = (AGENT_STATE.get('agents') or {}).get(agent_name) or {}
            latest = dict(prev.get('host_metrics_latest') or {}) if isinstance(prev.get('host_metrics_latest'), dict) else {}
            latest[(row['hostname'] or row['ip']).lower()] = row
            AGENT_STATE.setdefault('agents', {})[agent_name] = {
                **prev,
                'name': agent_name,
                'last_seen': now,
                'remote_addr': host,
                'version': prev.get('version') or 'ssh-monitor',
                'host_metrics_latest': latest,
                'host_metrics_at': now,
                'host_metrics_count': int(prev.get('host_metrics_count') or 0) + 1,
            }
            rec['ok'] = True
            rec['detail'] = f"cpu={row.get('cpu_pct')} mem={row.get('mem_pct')} disk={row.get('disk_pct')}"
        except SSHPolicyError as e:
            rec['detail'] = f'ssh policy: {str(e)[:180]}'
        except Exception as e:
            rec['detail'] = str(e)[:200]
        finally:
            try:
                client.close()
            except Exception:
                pass
        items.append(rec)
    SSH_MONITOR_STATE.update({"items": items[-100:], "targets": len(targets), "last_error": "", "running": False})
    try:
        bump_status()
    except Exception:
        pass
    return items


def ssh_monitor_status():
    cfg = (CFG.get('ssh_monitor') or {}) if isinstance(CFG, dict) else {}
    return {
        'ok': True,
        'enabled': bool(cfg.get('enabled')),
        'interval_seconds': _as_int(cfg.get('interval_seconds', 60), 60, 15),
        'last': SSH_MONITOR_STATE.get('last'),
        'running': bool(SSH_MONITOR_STATE.get('running')),
        'targets': SSH_MONITOR_STATE.get('targets', 0),
        'last_error': SSH_MONITOR_STATE.get('last_error', ''),
        'items': SSH_MONITOR_STATE.get('items') or [],
    }


def monitor_loop():
    from backend.services.orchestrator import monitor_loop as _ml
    def _periodic_checks():
        check_network_security()
        try:
            check_service_quality()
        except Exception as e:
            log(f"خطأ في فحص جودة الخدمة: {e}")
        try:
            check_ssh_host_metrics(force=False)
        except Exception as e:
            log(f"خطأ في مراقبة SSH للخوادم: {e}")
        try:
            check_expiry_monitor(force=False)
        except Exception as e:
            log(f"خطأ في فحص انتهاء الشهادات/النطاقات: {e}")
        try:
            check_license_state()
        except Exception as e:
            log(f"خطأ في فحص حالة الترخيص: {e}")
        try:
            check_anomaly_detection(force=False)
        except Exception as e:
            log(f"خطأ في كشف الشذوذ: {e}")
        try:
            check_auto_remediation()
        except Exception as e:
            log(f"خطأ في الاستجابة التلقائية: {e}")
        try:
            check_agents_offline()
        except Exception as e:
            log(f"خطأ في فحص الوكلاء: {e}")
        try:
            run_config_backups(force=False)
        except Exception as e:
            log(f"خطأ في نسخ إعدادات الأجهزة: {e}")
        try:
            maybe_send_scheduled_report()
        except Exception as e:
            log(f"خطأ في إرسال التقرير المجدول: {e}")

    return _ml(
        apply_maintenance_schedules=apply_maintenance_schedules,
        cycle_fn=cycle, bump_status=bump_status, record_samples=record_samples,
        prune_events=prune_events, prune_samples=prune_samples, dbm=DBM, log=log,
        hb_hour_get=lambda: HB_HOUR, lock=LOCK, devs=DEVS,
        smart_summary_text=smart_summary_text, fmt_dur=fmt_dur, notify=notify,
        last_cycle=LAST_CYCLE, interval_get=lambda: RUNTIME.get_interval(),
        security_check=_periodic_checks)


# ---------------------------------------------------------------- SNMP (extracted)
from backend.services import snmp as _snmp_svc  # noqa: E402

SYS_OIDS = _snmp_svc.SYS_OIDS
IF_BASE = _snmp_svc.IF_BASE
IF_COLUMNS = _snmp_svc.IF_COLUMNS
IFX_BASE = _snmp_svc.IFX_BASE
IFX_COLUMNS = _snmp_svc.IFX_COLUMNS
CPU_WALK = _snmp_svc.CPU_WALK
CPU_UCD_IDLE = _snmp_svc.CPU_UCD_IDLE
MEM_BASE = _snmp_svc.MEM_BASE
MEM_COLUMNS = _snmp_svc.MEM_COLUMNS
UCD_MEM_TOTAL = _snmp_svc.UCD_MEM_TOTAL
UCD_MEM_AVAIL = _snmp_svc.UCD_MEM_AVAIL
MT_OPT_BASE = _snmp_svc.MT_OPT_BASE
MT_OPT_COLUMNS = _snmp_svc.MT_OPT_COLUMNS
MT_WL_RTAB = _snmp_svc.MT_WL_RTAB
MT_WL_RTAB_COLUMNS = _snmp_svc.MT_WL_RTAB_COLUMNS
MT_WL_AP = _snmp_svc.MT_WL_AP
MT_WL_AP_COLUMNS = _snmp_svc.MT_WL_AP_COLUMNS
MT_WL_STAT = _snmp_svc.MT_WL_STAT
MT_WL_STAT_COLUMNS = _snmp_svc.MT_WL_STAT_COLUMNS
UB_WL_STAT = _snmp_svc.UB_WL_STAT
UB_WL_STAT_COLUMNS = _snmp_svc.UB_WL_STAT_COLUMNS
UB_WL_STA = _snmp_svc.UB_WL_STA
UB_WL_STA_COLUMNS = _snmp_svc.UB_WL_STA_COLUMNS
MT_HEALTH_TEMP = _snmp_svc.MT_HEALTH_TEMP
MT_HEALTH_CPU_TEMP = _snmp_svc.MT_HEALTH_CPU_TEMP

_num = _snmp_svc._num
_snmp_credentials = _snmp_svc._snmp_credentials
_make_snmp_client = _snmp_svc._make_snmp_client
_read_interfaces = _snmp_svc._read_interfaces
_read_wifi = _snmp_svc._read_wifi
_read_wifi_bridge = _snmp_svc._read_wifi_bridge
poll_device = _snmp_svc.poll_device
snmp_candidates = _snmp_svc.snmp_candidates
snmp_loop = _snmp_svc.snmp_loop
snmp_summary = _snmp_svc.snmp_summary
snmp_history = _snmp_svc.snmp_history
snmp_snapshot = _snmp_svc.snmp_snapshot

# explicit re-exports for static analysis
ARP_KINDS = _snmp_svc.ARP_KINDS
ARP_PHYS = _snmp_svc.ARP_PHYS
CLIENT_FIELDS = _snmp_svc.CLIENT_FIELDS
CPU_UCD_IDLE = _snmp_svc.CPU_UCD_IDLE
CPU_WALK = _snmp_svc.CPU_WALK
IFX_BASE = _snmp_svc.IFX_BASE
IFX_COLUMNS = _snmp_svc.IFX_COLUMNS
IF_BASE = _snmp_svc.IF_BASE
IF_COLUMNS = _snmp_svc.IF_COLUMNS
LEFT_AFTER = _snmp_svc.LEFT_AFTER
MEM_BASE = _snmp_svc.MEM_BASE
MEM_COLUMNS = _snmp_svc.MEM_COLUMNS
MT_HEALTH_CPU_TEMP = _snmp_svc.MT_HEALTH_CPU_TEMP
MT_HEALTH_TEMP = _snmp_svc.MT_HEALTH_TEMP
MT_OPT_BASE = _snmp_svc.MT_OPT_BASE
MT_OPT_COLUMNS = _snmp_svc.MT_OPT_COLUMNS
MT_WL_AP = _snmp_svc.MT_WL_AP
MT_WL_AP_COLUMNS = _snmp_svc.MT_WL_AP_COLUMNS
MT_WL_RTAB = _snmp_svc.MT_WL_RTAB
MT_WL_RTAB_COLUMNS = _snmp_svc.MT_WL_RTAB_COLUMNS
MT_WL_STAT = _snmp_svc.MT_WL_STAT
MT_WL_STAT_COLUMNS = _snmp_svc.MT_WL_STAT_COLUMNS
ROUTER_NAMES = _snmp_svc.ROUTER_NAMES
SYS_OIDS = _snmp_svc.SYS_OIDS
UB_WL_STA = _snmp_svc.UB_WL_STA
UB_WL_STAT = _snmp_svc.UB_WL_STAT
UB_WL_STAT_COLUMNS = _snmp_svc.UB_WL_STAT_COLUMNS
UB_WL_STA_COLUMNS = _snmp_svc.UB_WL_STA_COLUMNS
UCD_MEM_AVAIL = _snmp_svc.UCD_MEM_AVAIL
UCD_MEM_TOTAL = _snmp_svc.UCD_MEM_TOTAL
WIFI_LOCK = _snmp_svc.WIFI_LOCK
_alert_ready = _snmp_svc._alert_ready
_detect_vendor = _snmp_svc._detect_vendor
_dev_limit = _snmp_svc._dev_limit
_if_name = _snmp_svc._if_name
_make_snmp_client = _snmp_svc._make_snmp_client
_mbps = _snmp_svc._mbps
_num = _snmp_svc._num
_read_arp = _snmp_svc._read_arp
_read_cpu = _snmp_svc._read_cpu
_read_custom_sensors = _snmp_svc._read_custom_sensors
_read_interfaces = _snmp_svc._read_interfaces
_read_memory = _snmp_svc._read_memory
_read_optical = _snmp_svc._read_optical
_read_temperature = _snmp_svc._read_temperature
_read_wifi = _snmp_svc._read_wifi
_read_wifi_bridge = _snmp_svc._read_wifi_bridge
_safe_walk = _snmp_svc._safe_walk
_seconds = _snmp_svc._seconds
_sensor_number = _snmp_svc._sensor_number
_sensor_state = _snmp_svc._sensor_state
_snmp_credentials = _snmp_svc._snmp_credentials
_store_sensor_samples = _snmp_svc._store_sensor_samples
_walk_table = _snmp_svc._walk_table
mac_directory = _snmp_svc.mac_directory
mac_labels = _snmp_svc.mac_labels
norm_mac = _snmp_svc.norm_mac
note_new_macs = _snmp_svc.note_new_macs
poll_all = _snmp_svc.poll_all
poll_device = _snmp_svc.poll_device
refresh_router_names = _snmp_svc.refresh_router_names
snmp_candidates = _snmp_svc.snmp_candidates
snmp_history = _snmp_svc.snmp_history
snmp_loop = _snmp_svc.snmp_loop
snmp_snapshot = _snmp_svc.snmp_snapshot
snmp_summary = _snmp_svc.snmp_summary
track_wifi = _snmp_svc.track_wifi

def _configure_snmp_service():
    _snmp_svc.configure(
        _host=sys.modules[__name__],
        log=log, log_event=log_event, notify=notify, now_str=now_str,
        db_exec=db_exec, db_execmany=db_execmany, LOCK=LOCK, DEVS=DEVS, RUNTIME=RUNTIME, SNMP=SNMP,
        CFG=CFG, DBM=DBM, suppressed=suppressed,
        _as_int=_as_int, _as_range=_as_range, _as_bool=getattr(_snmp_svc, "_as_bool", None),
        SNMPClient=SNMPClient, SNMPError=SNMPError, SNMPTimeout=SNMPTimeout,
        parse_sensors=parse_sensors, fmt_dur=fmt_dur,
        THRESHOLDS_DEFAULTS=THRESHOLDS_DEFAULTS,
        _get_snmp_on=lambda: RUNTIME.get_snmp_on(),
        _get_disc_on=lambda: RUNTIME.get_disc_on(),
        _get_disc=lambda: DISC,
        bump_status=bump_status,
        track_snmp_changes=track_snmp_changes)


# ---------------------------------------------------------------- لوحة التحكم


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


def _csrf_cookie():
    # Cookie منفصلة لكل منفذ، وتبقى قابلة للقراءة من JavaScript لإرسال الترويسة.
    return f"nabd_csrf_{DASH_PORT}"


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
        max_fails = RUNTIME.get_auth_max_fails() if RUNTIME is not None else AUTH_MAX_FAILS
        block_seconds = RUNTIME.get_auth_block_seconds() if RUNTIME is not None else AUTH_BLOCK_SECONDS
        if len(times) < max_fails:
            return None
        rec["until"] = now + block_seconds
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


def _auth():
    g.role = auth.ADMIN
    if request.path.startswith("/static/"):
        return None
    if request.endpoint in ("auth.welcome_page", "observability.healthz", "observability.favicon",
                            "observability.public_status_page", "observability.api_public_status",
                            "observability.api_widget_summary",
                            "pwa.manifest", "pwa.service_worker",
                            "pwa.icon", "pwa.icon_maskable",
                            "agents_ingest.api_agent_ingest",
                            "agents_ingest.api_agent_config"):
        return None
    if not _trusted_request_host():
        return Response("اسم المضيف غير مسموح به", 421)
    if (not DASH_PW or request.endpoint in ("auth.login_page", "auth.api_login",
                                            "passkeys.login_options",
                                            "passkeys.login_verify")
            or (request.endpoint or "").startswith("pwa.")):
        return None
    ip = request.remote_addr or "-"
    role = SESSIONS.role(request.cookies.get(_session_cookie()))
    if role:
        g.via = "session"
        g.user = SESSIONS.user(request.cookies.get(_session_cookie()))
    if not role:
        role = token_role(_bearer_token())   # تكاملات API برمز مستقل
        if role:
            g.via = "token"
    if not role:
        blocked = _blocked_reply(ip)
        if blocked:
            return blocked
        if BASIC_AUTH_ENABLED:
            basic = request.authorization     # للسكربتات وأدوات المراقبة
            if basic and basic.password is not None:
                role = auth.role_for(basic.password, DASH_PW, VIEWER_PW, OPERATOR_PW)
                if not role:
                    return _record_failure(ip) or Response("كلمة المرور خاطئة", 401)
                g.via = "basic"
                with AUTH_FAIL_LOCK:
                    AUTH_FAILS.pop(ip, None)
    if not role:
        if request.path in ("/", "/noc", "/kiosk"):
            nxt = request.full_path if request.query_string else request.path
            if nxt not in ("/", "/?", "/login"):
                from urllib.parse import quote
                return redirect("/login?next=" + quote(nxt, safe=""))
            return redirect("/login")
        return jsonify({"ok": False, "error": "سجّل الدخول أولاً"}), 401
    g.role = role
    if not auth.allowed(role, request.method, request.path):
        return jsonify({"ok": False, "error": "حسابك للمشاهدة فقط"}), 403
    return None


def _headers(resp):
    if resp is None:
        return resp
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Permissions-Policy",
                            "camera=(), microphone=(), geolocation=()")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; script-src-attr 'none'; "
        "style-src 'self'; style-src-attr 'none'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; font-src 'self' data:; object-src 'none'; "
        "base-uri 'self'; form-action 'self'; frame-ancestors 'self'")
    if request.is_secure:
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if request.path.startswith("/static/"):
        # الملفات الثابتة تحمل رقم إصدار في رابطها: كاش طويل آمن
        resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    elif request.path in ("/", "/login", "/welcome") or request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


INFRA_TYPES = {"switch": ("switch",), "ap": ("wifi", "ap", "ubiquiti"),
               "router": ("router", "mikrotik", "routeros")}


def alert_counts():
    try:
        data = active_alerts()
        counts = dict(data.get("counts") or {})
        counts["maint"] = len(data.get("maintenance") or [])
        return counts
    except Exception:
        return {"total": 0, "critical": 0, "warning": 0, "unacked": 0, "maint": 0}


def _write_guard():
    if request.method in ("POST", "PUT", "PATCH") and not request.is_json:
        return jsonify({"ok": False, "error": "أرسل البيانات بصيغة JSON"}), 415
    origin = request.headers.get("Origin")
    if origin and urlparse(origin).netloc != request.host:
        return jsonify({"ok": False, "error": "طلب غير مسموح"}), 403
    # حماية CSRF إضافية: المتصفحات الحديثة ترسل Sec-Fetch-Site
    site = request.headers.get("Sec-Fetch-Site")
    if not origin and site and site not in ("same-origin", "none"):
        return jsonify({"ok": False, "error": "طلب غير مسموح"}), 403
    # CSRF مطلوب فقط لجلسات Cookie؛ Bearer وBasic لا يعتمدان على Cookie المتصفح.
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and getattr(g, "via", "") == "session":
        expected = request.cookies.get(_csrf_cookie(), "")
        provided = request.headers.get("X-CSRF-Token", "")
        if (not expected or not provided or
                not hmac.compare_digest(str(expected), str(provided))):
            return jsonify({"ok": False, "error": "رمز CSRF مفقود أو غير صالح"}), 403
    return None


# مسارات الأمان (التدقيق والرموز) انتقلت إلى وحدة مستقلة ضمن خطة التفكيك
from backend.api.security import register as register_security  # noqa: E402




# مسارات الصيانة انتقلت إلى وحدة مستقلة ضمن خطة التفكيك
from backend.api.maintenance import register as register_maintenance  # noqa: E402


def _device_snapshot(name):
    with LOCK:
        dev = DEVS.get(name)
        return dict(dev) if dev else None





# مسار البنية التحتية للقراءة فقط انتقل أيضاً إلى وحدة مستقلة
from backend.api.infra import register as register_infra  # noqa: E402


def _devices_snapshot():
    with LOCK:
        return {n: dict(d) for n, d in DEVS.items()}


def _states_snapshot():
    with RUNTIME.snmp_lock:
        return {n: copy.deepcopy(s) for n, s in RUNTIME.snmp_state.items()}



def _problems_snapshot():
    """لقطة مركز حل المشاكل: تنبيهات + تشخيصات مفتوحة + إنترنت + SNMP + إشارة ضعيفة."""
    diagnoses = {}
    try:
        for name, cause, details in db_exec(
                "SELECT name,cause,details FROM incidents "
                "WHERE kind='device' AND ended IS NULL"):
            try:
                found = json.loads(details or "{}")
            except ValueError:
                found = {}
            if isinstance(found, dict):
                found.setdefault("cause", cause or "")
                diagnoses[name] = found
    except Exception as e:
        log(f"تعذر جلب تشخيصات مركز حل المشاكل: {e}")
    weak = []
    try:
        for ap, mac, ip, label, since, missed, details in db_exec(
                "SELECT ap,mac,ip,name,since,missed,details FROM wifi_clients"):
            if missed is not None and missed >= LEFT_AFTER:
                continue
            try:
                info = json.loads(details or "{}")
            except ValueError:
                info = {}
            signal = info.get("signal") if isinstance(info, dict) else None
            if isinstance(signal, (int, float)) and signal < -75:
                weak.append({"ap": ap, "mac": mac, "ip": ip or "",
                             "name": label or mac, "signal": signal,
                             "since": since})
    except Exception as e:
        log(f"تعذر جلب عملاء الإشارة الضعيفة: {e}")
    return build_problems(
        active_alerts(), _devices_snapshot(), diagnoses=diagnoses,
        net=dict(NET), snmp_states=_states_snapshot(), weak_clients=weak,
        source_health=source_health_snapshot(),
        last_check=LAST_CYCLE.get("at") or None)





# مسارات التنبيهات والبث الحي (SSE) انتقلت إلى وحدة مستقلة
from backend.api.alerts import register as register_alerts  # noqa: E402


def _status_wait(last_seen, timeout):
    with STATUS_COND:
        if last_seen >= 0 and STATUS_REV == last_seen:
            STATUS_COND.wait(timeout)
        return STATUS_REV





# مسارات قاعدة البيانات والنسخ الاحتياطي انتقلت إلى وحدة مستقلة
from backend.api.database import register as register_database  # noqa: E402


def _config_snapshot():
    with CFG_LOCK:
        return copy.deepcopy(CFG)


def _save_and_apply(cfg):
    dash = (cfg or {}).get("dashboard") or {}
    effective_dash_password = (os.environ.get("NABD_DASH_PASSWORD_HASH", "")
                               or os.environ.get("NABD_DASH_PASSWORD", "")
                               or str(dash.get("password") or ""))
    _validate_dashboard_binding(dash.get("host") or "127.0.0.1",
                                effective_dash_password)
    save_config_file(cfg)
    apply_runtime_config(cfg)





# مسارات المراقبة والصحة والتقارير انتقلت إلى backend/api/observability.py
from backend.api.observability import register as register_observability  # noqa: E402
from backend.api.otel import register as register_otel  # noqa: E402
from backend.api.cep import register as register_cep  # noqa: E402

# مسارات الدخول والخروج والتحقق بخطوتين انتقلت إلى backend/api/auth.py
from backend.api.auth import register as register_auth_routes  # noqa: E402

# مسارات السجل والحوادث انتقلت إلى backend/api/events.py
from backend.api.events import register as register_events  # noqa: E402

# مسارات المتصلين انتقلت إلى backend/api/clients.py
from backend.api.clients import register as register_clients  # noqa: E402

# مسارات الإشعارات (تيليجرام/Webhook/البريد) انتقلت إلى backend/api/notify.py
from backend.api.notify import register as register_notify  # noqa: E402
from backend.api.webpush import register as register_webpush  # noqa: E402
from backend.api.meta import register as register_meta  # noqa: E402
from backend.api.prefs import register as register_prefs  # noqa: E402
from backend.api.users import register as register_users  # noqa: E402
from backend.api.passkeys import register as register_passkeys  # noqa: E402

# مسارات الفحص والاكتشاف انتقلت إلى backend/api/scan.py
from backend.api.scan import register as register_scan  # noqa: E402

# مسارات فحص المنافذ وSNMP انتقلت إلى backend/api/snmp_routes.py
from backend.api.snmp_routes import register as register_snmp  # noqa: E402

# أدوات التشخيص السريعة (Traceroute/منافذ/إعادة تشغيل)
from backend.api.tools import register as register_tools  # noqa: E402

# مسارات الإعدادات انتقلت إلى backend/api/settings.py
from backend.api.settings import register as register_settings  # noqa: E402

# مسارات قراءة فقط فوق حالات الاستخدام الأربع
from backend.api.insights import register as register_insights  # noqa: E402


def _register_nabd_blueprints(app, runtime=None):
    """Register all current Nabd Blueprints with explicit injected dependencies.

    App factory boundary; no routes are added/removed. Order preserves current
    registration order; `devices` is appended after core Blueprints.
    """
    register_security(app, db_exec, auth, _write_guard, SAMPLE_RANGES, log,
                      on_token_change=lambda: TOKEN_ROLES.clear())

    register_maintenance(app, db_exec=db_exec, guard=_write_guard, as_int=_as_int,
                         device_get=_device_snapshot, set_maintenance=set_maintenance,
                         log_event=log_event, log=log, bump_status=bump_status,
                         sched_done=MAINT_SCHED_DONE,
                         scope_names=maintenance_scope_names,
                         apply_schedules=apply_maintenance_schedules,
                         recompute=recompute_maintenance)

    register_infra(app, devices_snapshot=_devices_snapshot,
                   states_snapshot=_states_snapshot,
                   snmp_enabled=lambda: RUNTIME.get_snmp_on(), infra_types=INFRA_TYPES)

    register_alerts(app, active_alerts=active_alerts, ack_alert=ack_alert,
                    bump_status=bump_status, ack_statuses=ACK_STATUSES,
                    status_wait=_status_wait, guard=_write_guard,
                    problems_snapshot=_problems_snapshot)

    register_database(app, dbm=DBM, version=VERSION, guard=_write_guard, as_int=_as_int,
                      config_snapshot=_config_snapshot,
                      normalize_config=_normalize_config,
                      save_and_apply=_save_and_apply, log_event=log_event, log=log)

    from backend.api.config_backup import register as register_config_backup
    register_config_backup(app, guard=_write_guard, run_backup=run_config_backups,
                           list_backups=list_config_backups, get_diff=get_config_backup_diff,
                           get_file=get_config_backup_file, status_get=config_backup_status)

    from backend.api.expiry import register as register_expiry
    register_expiry(app, guard=_write_guard, status_get=expiry_monitor_status, run_check=check_expiry_monitor)

    from backend.api.topology import register as register_topology
    register_topology(app, guard=_write_guard, discover=topology_discover, apply_links=topology_apply_links, status_get=topology_status)

    from backend.api.agents import register as register_agents
    register_agents(app, ingest=agent_ingest, status_get=agents_status, make_config=agent_make_config,
                    guard=_write_guard, get_config=agent_get_config, host_metrics_get=agents_host_metrics)

    from backend.api.devices import register as register_devices
    register_devices(app, db_exec=db_exec, add_device=add_device,
                     delete_device=delete_device, update_device=update_device,
                     write_guard=_write_guard, log_event=log_event, log=log,
                     bump_status=bump_status, lock=LOCK, devs=DEVS)

    register_observability(
        app, db_exec=db_exec, LOCK=LOCK, DEVS=DEVS, NET=NET, RUNTIME=RUNTIME,
        DBM=DBM, STARTED_AT=STARTED_AT, VERSION=VERSION, LAST_CYCLE=LAST_CYCLE,
        SAMPLE_RANGES=SAMPLE_RANGES, COLLECTOR_SERVICE=COLLECTOR_SERVICE,
        maintenance_map=maintenance_map, snmp_summary=snmp_summary,
        snmp_candidates=snmp_candidates, alert_counts=alert_counts,
        active_alerts=active_alerts, metrics_series=metrics_series,
        sla_report=sla_report, smart_summary=smart_summary, fmt_dur=fmt_dur,
        collector_payload=collector_payload,
        get_interval=lambda: RUNTIME.get_interval(), get_live_seconds=lambda: RUNTIME.get_live_seconds(),
        get_workers=lambda: RUNTIME.get_workers(), get_snmp_on=lambda: RUNTIME.get_snmp_on(),
        get_dash_pw=lambda: RUNTIME.get_dash_pw(), get_ping_tracker=lambda: PING_TRACKER,
        page=lambda: PAGE, get_publisher=lambda: COLLECTOR_PUBLISHER,
        get_basic_auth_enabled=lambda: RUNTIME.get_basic_auth_enabled(),
        get_tls_active=lambda: RUNTIME.get_tls_active(),
        get_mfa_secret=lambda: RUNTIME.get_mfa_secret(),
        mfa_secret_from_env=lambda: bool(os.environ.get("NABD_MFA_SECRET")),
        service_quality_get=lambda: SERVICE_QUALITY_STATE.get("items") or [],
        get_report_branding=lambda: (CFG.get("reports") or {}),
        maybe_send_scheduled_report=maybe_send_scheduled_report,
        report_html_fn=_report_html,
        get_language=lambda: language_from_config(CFG),
        write_guard=_write_guard)

    register_otel(app, guard=_write_guard)
    register_cep(app, guard=_write_guard, get_engine=lambda: _ensure_cep_engine())

    register_auth_routes(
        app, AUTH_FAILS=AUTH_FAILS, AUTH_FAIL_LOCK=AUTH_FAIL_LOCK,
        SESSIONS=SESSIONS, MFA_PENDING=MFA_PENDING, CFG=CFG,
        CFG_LOCK=CFG_LOCK, _audit_login=_audit_login,
        _blocked_reply=_blocked_reply, _record_failure=_record_failure,
        _session_cookie=_session_cookie, _csrf_cookie=_csrf_cookie,
        _write_guard=_write_guard,
        totp_verify=totp_verify, apply_runtime_config=apply_runtime_config,
        save_config_file=save_config_file,
        migrate_password=_migrate_password_hash,
        get_dash_pw=lambda: RUNTIME.get_dash_pw(), get_viewer_pw=lambda: RUNTIME.get_viewer_pw(),
        get_operator_pw=lambda: RUNTIME.get_operator_pw(), get_mfa_secret=lambda: RUNTIME.get_mfa_secret(),
        device_count=lambda: len(DEVS), log=log,
        users_path=os.path.join(BASE, "users.json"))

    register_events(app, db_exec=db_exec, log=log, _write_guard=_write_guard,
                    SAMPLE_RANGES=SAMPLE_RANGES,
                    get_language=lambda: language_from_config(CFG))

    register_clients(app, DEVS=DEVS, LOCK=LOCK, RUNTIME=RUNTIME,
                     WIFI_LOCK=WIFI_LOCK, mac_directory=mac_directory,
                     mac_labels=mac_labels, norm_mac=norm_mac, db_exec=db_exec,
                     log=log, _write_guard=_write_guard, LEFT_AFTER=LEFT_AFTER,
                     get_snmp=lambda: SNMP, get_snmp_on=lambda: RUNTIME.get_snmp_on())

    register_meta(app, get_version=lambda: VERSION)
    register_prefs(app, _write_guard=_write_guard,
                   prefs_path=os.path.join(BASE, "prefs.json"))
    register_users(app, _write_guard=_write_guard,
                   users_path=os.path.join(BASE, "users.json"))
    register_passkeys(app, _write_guard=_write_guard,
                      users_path=os.path.join(BASE, "users.json"),
                      SESSIONS=SESSIONS, _session_cookie=_session_cookie,
                      _csrf_cookie=_csrf_cookie)
    register_webpush(app, _write_guard=_write_guard,
                     get_webpush=lambda: WEBPUSH, now_str=now_str)
    register_notify(app, _write_guard=_write_guard, now_str=now_str,
                    tg_send=tg_send, webhook_ready=webhook_ready,
                    webhook_send=webhook_send, email_send=email_send,
                    get_chats=lambda: RUNTIME.chats, get_tg_on=lambda: RUNTIME.get_tg_on(),
                    get_token=lambda: TOKEN, get_email=lambda: EMAIL)

    register_scan(app, _write_guard=_write_guard,
                  start_scan_async=lambda *a, **k: start_scan_async(*a, **k),
                  add_scan_candidates=lambda *a, **k: add_scan_candidates(*a, **k),
                  log_event=log_event, notify=notify, log=log,
                  bump_status=bump_status, _discover_missing=_discover_missing,
                  run_discovery=lambda *a, **k: run_discovery(*a, **k),
                  SCAN_LOCK=SCAN_LOCK, SCAN_STATE=SCAN_STATE,
                  DISCOVER_LOCK=DISCOVER_LOCK, get_disc_on=lambda: RUNTIME.get_disc_on())

    register_snmp(app, DEVS=DEVS, LOCK=LOCK, RUNTIME=RUNTIME, SYS_OIDS=SYS_OIDS,
                  SAMPLE_RANGES=SAMPLE_RANGES, db_exec=db_exec, log=log,
                  _write_guard=_write_guard, ping=ping, poll_device=poll_device,
                  poll_all=poll_all, snmp_history=snmp_history,
                  snmp_snapshot=snmp_snapshot, valid_ip=valid_ip,
                  _detect_vendor=_detect_vendor, _num=_num, _read_cpu=_read_cpu,
                  _read_interfaces=_read_interfaces, _read_memory=_read_memory,
                  _read_optical=_read_optical, _read_wifi=_read_wifi,
                  _snmp_credentials=_snmp_credentials,
                  check_ports=lambda *a, **k: check_ports(*a, **k),
                  SNMPClient=SNMPClient, SNMPError=SNMPError,
                  get_snmp=lambda: SNMP, get_snmp_on=lambda: RUNTIME.get_snmp_on())

    register_tools(app, devices=DEVS, lock=LOCK, write_guard=_write_guard,
                   config_snapshot=_config_snapshot,
                   get_dash_pw=lambda: RUNTIME.get_dash_pw(), log=log)

    register_settings(
        app, CFG=CFG, CFG_LOCK=CFG_LOCK, RUNTIME=RUNTIME, VERSION=VERSION,
        _write_guard=_write_guard, bump_status=bump_status, log=log,
        valid_ip=valid_ip, notif_on=notif_on, webhook_ready=webhook_ready,
        apply_runtime_config=apply_runtime_config,
        save_config_file=save_config_file,
        _effective_subnets=lambda *a, **k: _effective_subnets(*a, **k),
        subnet_prefix=lambda *a, **k: subnet_prefix(*a, **k),
        _valid_subnet=lambda *a, **k: _valid_subnet(*a, **k),
        get_auth_block_seconds=lambda: RUNTIME.get_auth_block_seconds(),
        get_auth_max_fails=lambda: RUNTIME.get_auth_max_fails(),
        get_chats=lambda: RUNTIME.chats, get_dash_host=lambda: RUNTIME.get_dash_host(),
        get_dash_port=lambda: RUNTIME.get_dash_port(), get_dash_pw=lambda: RUNTIME.get_dash_pw(),
        get_disc_on=lambda: RUNTIME.get_disc_on(),
        get_events_keep_days=lambda: RUNTIME.get_events_keep_days(),
        get_hb_hour=lambda: RUNTIME.get_hb_hour(), get_interval=lambda: RUNTIME.get_interval(),
        get_live_seconds=lambda: RUNTIME.get_live_seconds(),
        get_mfa_secret=lambda: RUNTIME.get_mfa_secret(),
        get_operator_pw=lambda: OPERATOR_PW,
        get_probe_timeout=lambda: RUNTIME.get_probe_timeout(),
        get_tg_on=lambda: RUNTIME.get_tg_on(), get_thresh=lambda: RUNTIME.get_thresh(),
        get_token_ok=lambda: TOKEN_OK, get_viewer_pw=lambda: VIEWER_PW,
        get_workers=lambda: WORKERS,
        get_basic_auth_enabled=lambda: BASIC_AUTH_ENABLED)

    register_insights(
        app, devices_snapshot=_devices_snapshot,
        alerts_snapshot=lambda: (active_alerts() or {}).get("alerts") or [],
        diagnose=diagnose)

    # PWA is registered by backend.app.create_app before this helper.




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


# مسارات /api/db/* انتقلت إلى backend/api/database.py ضمن خطة التفكيك.


STATIC_DIR = os.path.join(BASE, "static")


def _static_ver(name):
    """بصمة قصيرة لمحتوى الملف الثابت لتفادي الكاش القديم بعد كل تحديث."""
    try:
        with open(os.path.join(STATIC_DIR, name), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:10]
    except OSError:
        return str(VERSION)


def _init_app():
    """ينشئ تطبيق Flask ويسجّل Blueprints والخطافات مرة واحدة فقط."""
    global app, PAGE, _APP_READY
    if _APP_READY:
        return app
    app = create_app(runtime=RUNTIME, app_name=__name__)
    app.before_request(_auth)
    app.after_request(_headers)
    _register_nabd_blueprints(app, runtime=RUNTIME)
    app.after_request(_audit_write)
    # يثبّت رقم الإصدار في روابط CSS/JS: كل تعديل يغيّر الرابط فيتجاوز الكاش
    def _stamp(html):
        for name in ("app.css", "app.js", "features.js", "i18n.js", "boot.js", "login.js",
                     "login.css", "marketing.css", "plans.css",
                     "vendor/bootstrap.rtl.min.css",
                     "vendor/bootstrap.bundle.min.js",
                     "qrcode.min.js"):
            html = html.replace(name.split("/")[-1] + "?v=__V__",
                                name.split("/")[-1] + "?v=" + _static_ver(name))
        return html

    PAGE = _stamp(PAGE)
    try:
        import web.pages as _wp
        _wp.PAGE = PAGE
        _wp.LOGIN_PAGE = _stamp(_wp.LOGIN_PAGE)
        _wp.MARKETING_PAGE = _stamp(_wp.MARKETING_PAGE)
        try:
            import backend.api.auth as _auth_mod
            _auth_mod.LOGIN_PAGE = _wp.LOGIN_PAGE
            _auth_mod.MARKETING_PAGE = _wp.MARKETING_PAGE
        except Exception:
            pass
    except Exception:
        pass
    _APP_READY = True
    return app


PASSIVE_STATE = {"syslog_packets": 0, "trap_packets": 0, "last_event": None, "started": False}


def _device_name_by_ip(ip):
    ip = str(ip or '').strip()
    if not ip:
        return ip
    with LOCK:
        for d in DEVS.values():
            if str(d.get('ip') or '').strip() == ip:
                return d.get('name') or ip
    return ip


def _passive_should_alert(text, cfg):
    t = str(text or '').lower()
    for kw in (cfg.get('alert_keywords') or []):
        kw = str(kw or '').strip().lower()
        if kw and kw in t:
            return kw
    return None


def _parse_syslog_message(data):
    msg = (data or b'').decode('utf-8', errors='replace').strip()
    pri = None
    sev = None
    facility = None
    rest = msg
    if rest.startswith('<'):
        end = rest.find('>')
        if end > 1:
            try:
                pri = int(rest[1:end])
                facility = pri // 8
                sev = pri % 8
                rest = rest[end+1:].strip()
            except Exception:
                pass
    # strip timestamp/host prefix loosely
    # RFC3164: <pri>Mmm dd hh:mm:ss host tag: msg
    parts = rest.split(' ', 4)
    host = None
    body = rest
    if len(parts) >= 5 and ':' in parts[3]:
        # likely month day time host rest
        host = parts[3]
        body = ' '.join(parts[4:]).strip()
    elif len(parts) >= 4 and ':' in parts[2]:
        host = parts[2]
        body = ' '.join(parts[3:]).strip()
    return {"raw": msg[:2000], "message": body[:1000], "host": host, "priority": pri, "severity": sev, "facility": facility}


def _handle_passive_event(source, kind, message, severity_hint=None):
    name = _device_name_by_ip(source)
    now = time.time()
    etype = kind
    msg = str(message or '').strip()[:1000]
    PASSIVE_STATE["last_event"] = {"ts": now, "source": source, "name": name, "kind": kind, "message": msg[:300]}
    try:
        log_event(now, name, source or '-', etype)
    except Exception:
        pass
    try:
        log(f"[{kind}] {name} ({source}): {msg[:240]}")
    except Exception:
        pass
    pm = (CFG.get('passive_monitoring') or {}) if isinstance(CFG, dict) else {}
    kw = _passive_should_alert(msg, pm)
    # severity from syslog: 0-3 critical-ish
    critical = bool(kw) or (isinstance(severity_hint, int) and severity_hint <= 3)
    if critical:
        label = f"كلمة مفتاحية: {kw}" if kw else f"severity={severity_hint}"
        try:
            notify(f"📥 حدث فوري ({kind}) من {name} ({source})\n{msg[:500]}\n{label}", "passive")
        except Exception:
            pass


def _syslog_listener():
    pm = (CFG.get('passive_monitoring') or {}) if isinstance(CFG, dict) else {}
    cfg = (pm.get('syslog') or {})
    host = str(cfg.get('host') or '0.0.0.0')
    port = _as_int(cfg.get('port', 5140), 5140, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((host, port))
    except Exception as e:
        log(f"Syslog listener تعذر البدء على {host}:{port}: {e}")
        return
    sock.settimeout(1.0)
    log(f"Syslog listener يعمل على UDP {host}:{port}")
    while True:
        try:
            data, addr = sock.recvfrom(8192)
        except socket.timeout:
            continue
        except Exception:
            time.sleep(0.2)
            continue
        PASSIVE_STATE['syslog_packets'] = int(PASSIVE_STATE.get('syslog_packets') or 0) + 1
        src = addr[0] if addr else ''
        try:
            parsed = _parse_syslog_message(data)
            _handle_passive_event(src, 'syslog', parsed.get('message') or parsed.get('raw') or '', parsed.get('severity'))
        except Exception as e:
            try:
                log(f"خطأ معالجة syslog من {src}: {e}")
            except Exception:
                pass


def _snmp_trap_listener():
    pm = (CFG.get('passive_monitoring') or {}) if isinstance(CFG, dict) else {}
    cfg = (pm.get('traps') or {})
    host = str(cfg.get('host') or '0.0.0.0')
    port = _as_int(cfg.get('port', 1620), 1620, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((host, port))
    except Exception as e:
        log(f"SNMP trap listener تعذر البدء على {host}:{port}: {e}")
        return
    sock.settimeout(1.0)
    log(f"SNMP trap listener يعمل على UDP {host}:{port}")
    while True:
        try:
            data, addr = sock.recvfrom(16384)
        except socket.timeout:
            continue
        except Exception:
            time.sleep(0.2)
            continue
        PASSIVE_STATE['trap_packets'] = int(PASSIVE_STATE.get('trap_packets') or 0) + 1
        src = addr[0] if addr else ''
        # best-effort: extract printable strings
        text = ''.join(chr(b) if 32 <= b <= 126 or b in (9,10,13) else ' ' for b in data[:4000])
        text = ' '.join(text.split())
        # try to find OID-like pattern
        m = re.search(r'(1\.3\.6(?:\.\d+){2,20})', text)
        oid = m.group(1) if m else ''
        summary = f"SNMP trap/OID={oid} len={len(data)} {text[:300]}".strip()
        try:
            _handle_passive_event(src, 'snmp_trap', summary, None)
        except Exception as e:
            try:
                log(f"خطأ معالجة trap من {src}: {e}")
            except Exception:
                pass


TG_CMD_OFFSET = 0
TG_CMD_LOCK = threading.Lock()


def _tg_api(method, payload=None, timeout=20):
    token = str((CFG.get('telegram') or {}).get('token') or '').strip()
    if not token:
        return None
    try:
        r = requests.post(f"https://api.telegram.org/bot{token}/{method}", data=payload or {}, timeout=timeout)
        return r.json()
    except Exception:
        return None


def _tg_send_chat(chat_id, text):
    return _tg_api('sendMessage', {
        'chat_id': str(chat_id),
        'text': _translate(str(text), language_from_config(CFG))[:3900],
        'disable_web_page_preview': 'true'
    }, timeout=15)


def _parse_duration_seconds(token, default=3600):
    t = str(token or '').strip().lower()
    if not t:
        return default
    try:
        if t.endswith('h'):
            return max(60, int(float(t[:-1]) * 3600))
        if t.endswith('m'):
            return max(60, int(float(t[:-1]) * 60))
        if t.endswith('d'):
            return max(60, int(float(t[:-1]) * 86400))
        return max(60, int(float(t)) * 60)
    except Exception:
        return default


def _find_device_by_name_or_ip(q):
    q = str(q or '').strip().lower()
    if not q:
        return None
    with LOCK:
        for d in DEVS.values():
            if str(d.get('name') or '').strip().lower() == q or str(d.get('ip') or '').strip().lower() == q:
                return dict(d)
        for d in DEVS.values():
            if q in str(d.get('name') or '').strip().lower():
                return dict(d)
    return None


def _handle_tg_command(chat_id, text):
    parts = str(text or '').strip().split()
    if not parts:
        return
    cmd = parts[0].split('@')[0].lower()
    args = parts[1:]
    if cmd in ('/start', '/help'):
        _tg_send_chat(chat_id,
            "أوامر نبض:\n/status — ملخص الحالة\n/ping <name|ip> — فحص جهاز الآن\n/mute <name|ip> <1h|30m> — صيانة مؤقتة\n/unmute <name|ip> — إلغاء الصيانة")
        return
    if cmd == '/status':
        with LOCK:
            devs = [dict(d) for d in DEVS.values()]
        up = sum(1 for d in devs if d.get('eff') == 'up')
        down = [d for d in devs if d.get('eff') in ('down', 'unreachable')]
        total = len(devs)
        avail = (up / total * 100.0) if total else 0.0
        lines = [f"📊 حالة نبض: {up}/{total} متاح ({avail:.1f}%)", f"المتوقف/غير متاح: {len(down)}"]
        for d in down[:10]:
            lines.append(f"- {d.get('name')} ({d.get('ip')})")
        if len(down) > 10:
            lines.append(f"... و {len(down)-10} آخرين")
        _tg_send_chat(chat_id, "\n".join(lines))
        return
    if cmd == '/ping':
        if not args:
            _tg_send_chat(chat_id, "الاستخدام: /ping <name|ip>")
            return
        target = ' '.join(args).strip()
        d = _find_device_by_name_or_ip(target)
        if not d:
            _tg_send_chat(chat_id, "لم أجد الجهاز في الجرد. /ping يقتصر على أجهزة نبض المراقبة.")
            return
        ip = d.get('ip')
        name = d.get('name')
        try:
            up, rtt_ms, loss, _minr, _maxr, _avg, _jitter = ping(ip)
        except Exception:
            up, rtt_ms, loss = False, None, 100
        if not up:
            _tg_send_chat(chat_id, f"❌ {name} ({ip}) لا يستجيب (loss={loss}%)")
        else:
            _tg_send_chat(chat_id, f"✅ {name} ({ip}) يعمل — {float(rtt_ms or 0):.0f} ms (loss={loss}%)")
        return
    if cmd in ('/mute', '/maintenance'):
        if not args:
            _tg_send_chat(chat_id, "الاستخدام: /mute <name|ip> <1h|30m|2d>")
            return
        dur_tok = args[-1] if len(args) > 1 else '1h'
        name_q = ' '.join(args[:-1]).strip() if len(args) > 1 else args[0]
        d = _find_device_by_name_or_ip(name_q)
        if not d:
            d = _find_device_by_name_or_ip(' '.join(args))
            dur_tok = '1h'
        if not d:
            _tg_send_chat(chat_id, "لم أجد الجهاز. استخدم الاسم أو IP.")
            return
        secs = _parse_duration_seconds(dur_tok, 3600)
        until = time.time() + secs
        with LOCK:
            dev = DEVS.get(d['name'])
            if dev:
                dev['maint_until'] = until
        try:
            db_exec("INSERT INTO maintenance_windows(name,ip,starts_at,ends_at,reason,created_at) VALUES(?,?,?,?,?,?)",
                    (d['name'], d.get('ip', ''), time.time(), until, 'telegram mute', time.time()))
        except Exception:
            pass
        try:
            DBM.upsert('maintenance', {'name': d['name'], 'until': until}, conflict='name')
        except Exception:
            pass
        _tg_send_chat(chat_id, f"🔕 تم وضع {d['name']} في صيانة لمدة {int(secs/60)} دقيقة.")
        return
    if cmd == '/unmute':
        if not args:
            _tg_send_chat(chat_id, "الاستخدام: /unmute <name|ip>")
            return
        d = _find_device_by_name_or_ip(' '.join(args))
        if not d:
            _tg_send_chat(chat_id, "لم أجد الجهاز.")
            return
        with LOCK:
            dev = DEVS.get(d['name'])
            if dev:
                dev['maint_until'] = 0
        try:
            db_exec("DELETE FROM maintenance WHERE name=?", (d['name'],))
        except Exception:
            pass
        _tg_send_chat(chat_id, f"🔔 تم إلغاء صيانة {d['name']}.")
        return


def _tg_command_allowed(chat_id):
    """قائمة chat_ids فارغة تعني إغلاق الأوامر كلها، لا السماح للجميع."""
    return str(chat_id or "").strip() in _tg_allowed_chat_ids()


def _tg_allowed_chat_ids():
    return {str(c).strip() for c in (CFG.get('telegram') or {}).get('chat_ids') or []
            if str(c).strip() and not str(c).strip().startswith("PUT_")}


def tg_command_loop():
    global TG_CMD_OFFSET
    if not (CFG.get('telegram') or {}).get('token') and not os.environ.get("NABD_TELEGRAM_TOKEN", "").strip():
        return
    if not _tg_allowed_chat_ids():
        log('أوامر تيليجرام معطلة: telegram.chat_ids فارغة')
    log('Telegram command loop جاهز')
    while True:
        try:
            token = str((CFG.get('telegram') or {}).get('token') or '').strip()
            if not token:
                time.sleep(10); continue
            r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates",
                             params={'timeout': 20, 'offset': TG_CMD_OFFSET + 1}, timeout=30)
            data = r.json() if r.ok else {}
            for upd in (data.get('result') or []):
                TG_CMD_OFFSET = max(TG_CMD_OFFSET, int(upd.get('update_id') or 0))
                msg = upd.get('message') or upd.get('edited_message') or {}
                text = str(msg.get('text') or '').strip()
                chat = (msg.get('chat') or {})
                chat_id = str(chat.get('id') or '').strip()
                if not text.startswith('/') or not chat_id:
                    continue
                if not _tg_command_allowed(chat_id):
                    continue
                _handle_tg_command(chat_id, text)
        except Exception:
            time.sleep(5)


def start_passive_monitoring():
    pm = (CFG.get('passive_monitoring') or {}) if isinstance(CFG, dict) else {}
    if not pm.get('enabled'):
        return
    if PASSIVE_STATE.get('started'):
        return
    PASSIVE_STATE['started'] = True
    if (pm.get('syslog') or {}).get('enabled', True):
        threading.Thread(target=_syslog_listener, daemon=True, name='syslog-listener').start()
    if (pm.get('traps') or {}).get('enabled', True):
        threading.Thread(target=_snmp_trap_listener, daemon=True, name='snmp-trap-listener').start()


def bootstrap():
    """تهيّئة الحالة والتطبيق عند الطلب — بديل عن الآثار الجانبية وقت الاستيراد.

    آمنة للاستدعاء المتكرر. يستدعيها ``main()`` و``init_db()`` والمستهلكون
    (بما فيهم الاختبارات) قبل أول استخدام.
    """
    _init_state()
    _configure_snmp_service()
    return _init_app()


_APP_READY = False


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
                            timeout=0.9, retries=0,
                            require_v3=bool(SNMP.get("require_v3", False)))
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
    for c, k in zip(new, kinds, strict=False):
        c["kind"] = k
    append_csv(new)
    if live:
        with LOCK:
            for c in new:
                DEVS[c["name"]] = make_dev(c)
    return new


SOURCE_HEALTH = {}


def _source_health_update(source, result, *, interval=600, matched=0,
                          unmatched=0, aps=None):
    """يحدّث صحة مصدر عملاء ويضبط موعد المحاولة التالية مع تراجع عند الفشل."""
    now = time.time()
    entry = SOURCE_HEALTH.setdefault(source, {
        "source": source, "ok": True, "enabled": True, "last_attempt": None,
        "last_success": None, "since": None, "error": "", "error_code": "",
        "partial": False, "consecutive_failures": 0, "clients_seen": 0,
        "clients_matched": 0, "clients_unmatched": 0, "next_attempt_at": 0.0,
        "aps": []})
    entry["last_attempt"] = now
    entry["enabled"] = not result.get("disabled")
    entry["partial"] = bool(result.get("partial"))
    entry["clients_seen"] = len(result.get("clients") or [])
    entry["clients_matched"] = matched
    entry["clients_unmatched"] = unmatched
    if aps is not None:
        known = [a for a in entry.get("aps") or [] if a in DEVS]
        entry["aps"] = sorted(set(known) | set(aps))
    if result.get("ok"):
        entry.update({"ok": True, "last_success": now, "since": None,
                      "error": result.get("error") or "",
                      "error_code": result.get("error_code") or "",
                      "consecutive_failures": 0,
                      "next_attempt_at": now + max(60, interval)})
    else:
        failures = int(entry.get("consecutive_failures") or 0) + 1
        entry["consecutive_failures"] = failures
        entry["ok"] = False
        entry["error"] = str(result.get("error") or "فشل المصدر")[:300]
        entry["error_code"] = str(result.get("error_code") or "source_error")
        if not entry.get("since"):
            entry["since"] = now
        # تراجع أسّي بسقف ساعة مع jitter حتى لا نضرب مصدراً مريضاً.
        delay = min(3600, max(60, interval) * (2 ** min(failures - 1, 4)))
        entry["next_attempt_at"] = now + delay * random.uniform(0.85, 1.15)
    try:
        RUNTIME.source_health = SOURCE_HEALTH
    except Exception:
        pass
    return entry


def source_health_snapshot():
    return {k: dict(v) for k, v in SOURCE_HEALTH.items()}


LAST_ROS_WIFI = {"at": 0.0}
LAST_UNIFI_WIFI = {"at": 0.0}


def routeros_wifi_sync():
    """يجلب عملاء الواي فاي من راوتر MikroTik ويحفظهم، مع صحة مصدر صريحة."""
    disc_on = RUNTIME.get_disc_on() if RUNTIME is not None else DISC_ON
    if not disc_on:
        _source_health_update("routeros", {"ok": True, "disabled": True,
                                           "clients": []}, interval=600)
        return 0
    host = str((DISC.get("router") or {}).get("host") or "")
    with LOCK:
        ap = next((d["name"] for d in DEVS.values() if d["ip"] == host), None)
    if not ap:
        _source_health_update("routeros", {
            "ok": False, "clients": [], "error_code": "routeros_no_ap",
            "error": "لا جهاز مراقَب بعنوان راوتر الاكتشاف لربط عملاء RouterOS به"},
            interval=600)
        return 0
    import discover
    result = discover.fetch_wifi_clients_result(DISC)
    if not result.get("ok"):
        _source_health_update("routeros", result, interval=600, aps=[ap])
        return 0
    items = result.get("clients") or []
    names = {}
    names_error = ""
    try:
        names = discover.fetch_names(DISC)
    except Exception as exc:
        names_error = f"تعذر جلب أسماء/عناوين DHCP ({type(exc).__name__})"
    wifi = [{"kind": "client", "mac": x["mac"], "name": "",
             "ssid": x.get("ssid") or x.get("interface") or "",
             "signal": x.get("signal"), "noise": None, "snr": None,
             "tx_rate": x.get("tx_rate"), "rx_rate": x.get("rx_rate"),
             "ccq": None, "freq": None, "band": "", "ip": "", "uptime": None,
             "tx_bytes": None, "rx_bytes": None, "source": "routeros"}
            for x in items]
    arp = {mac: (info or {}).get("ip") for mac, info in (names or {}).items()}
    # فراغ مشروع يحدّث الغائبين؛ بيانات جزئية تحدّث الحاضرين فقط.
    track_wifi(ap, wifi, arp, time.time(),
               mark_gone=not result.get("partial") and not names_error)
    if names_error:
        result = dict(result, partial=True,
                      error=(result.get("error") or names_error))
    _source_health_update("routeros", result, interval=600,
                          matched=len(wifi), aps=[ap])
    return len(wifi)


def unifi_wifi_sync():
    """يجلب عملاء UniFi ويحدّثهم، مع تمييز الفشل عن الفراغ المشروع."""
    unifi = CFG.get("unifi") if isinstance(CFG, dict) else None
    interval = _as_float((unifi or {}).get("sync_minutes", 10), 10, 1) * 60
    if not isinstance(unifi, dict) or not unifi.get("enabled"):
        _source_health_update("unifi", {"ok": True, "disabled": True,
                                        "clients": []}, interval=interval)
        return 0
    import discover

    result = discover.fetch_unifi_clients_result(CFG)
    if not result.get("ok"):
        _source_health_update("unifi", result, interval=interval)
        return 0
    items = result.get("clients") or []
    with LOCK:
        by_name = {str(d.get("name") or "").strip().lower(): name
                   for name, d in DEVS.items() if d.get("name")}
        by_mac = {_mac_norm(d.get("mac")): name for name, d in DEVS.items()
                  if _mac_norm(d.get("mac"))}
    grouped = {}
    unmatched = 0
    for item in items:
        hint = str(item.get("ap") or "").strip()
        ap = by_name.get(hint.lower()) or by_mac.get(_mac_norm(hint))
        if not ap:
            unmatched += 1
            continue
        grouped.setdefault(ap, []).append(item)
    total = 0
    now = time.time()
    for ap, clients in grouped.items():
        wifi = [{
            "kind": "client", "mac": x["mac"], "name": x.get("name") or "",
            "ip": x.get("ip") or "", "ssid": x.get("ssid") or "",
            "signal": x.get("signal"), "noise": None, "snr": None,
            "tx_rate": x.get("tx_rate"), "rx_rate": x.get("rx_rate"),
            "ccq": None, "freq": None, "band": "", "uptime": x.get("uptime"),
            "tx_bytes": None, "rx_bytes": None, "source": "unifi",
        } for x in clients]
        arp = {x["mac"]: x.get("ip") or "" for x in clients}
        track_wifi(ap, wifi, arp, now)
        total += len(wifi)
    # نقطة فرغت تماماً: حدّث غائبيها بدل تجميدهم «متصلين» للأبد.
    known_aps = (SOURCE_HEALTH.get("unifi") or {}).get("aps") or []
    for ap in known_aps:
        if ap not in grouped and ap in DEVS:
            track_wifi(ap, [], {}, now)
    _source_health_update("unifi", result, interval=interval,
                          matched=total, unmatched=unmatched,
                          aps=list(grouped))
    return total


def _mac_norm(value):
    return str(value or "").strip().lower().replace("-", ":")


def _in_sensitive_subnet(ip, subnets):
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    for raw in subnets or []:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        if addr in net:
            return True
    return False


def security_findings():
    now = time.time()
    out = []
    for item in (SECURITY_STATE.get("findings") or []):
        it = dict(item)
        it["duration"] = max(0, now - float(it.get("since") or now))
        out.append(it)
    return out


def check_network_security(force=False):
    """كشف تعارض IP وظهور MAC جديد في نطاق حساس (يعتمد على ARP/RouterOS عند توفره)."""
    sec = (CFG.get("security") or {}) if isinstance(CFG, dict) else {}
    if not sec.get("enabled", True):
        SECURITY_STATE["findings"] = []
        return []
    now = time.time()
    cooldown = _as_int(sec.get("cooldown_minutes", 30), 30, 1) * 60
    if not force and now - float(SECURITY_STATE.get("last") or 0) < 60:
        return security_findings()
    SECURITY_STATE["last"] = now

    observations = []  # (ip, mac, source)
    # مصدر 1: RouterOS ARP/DHCP leases (أفضل مصدر)
    if DISC_ON:
        try:
            import discover as _discover
            data = _discover.fetch(DISC)
            for row in (data or {}).get("arp", []):
                ip = str(row.get("address") or row.get("ip") or "").strip()
                mac = _mac_norm(row.get("mac-address") or row.get("mac"))
                if valid_ip(ip) and mac:
                    observations.append((ip, mac, "router-arp"))
            for row in (data or {}).get("leases", []):
                ip = str(row.get("address") or row.get("active-address") or "").strip()
                mac = _mac_norm(row.get("mac-address") or row.get("mac"))
                if valid_ip(ip) and mac:
                    observations.append((ip, mac, "dhcp-lease"))
        except Exception as e:
            log(f"فحص أمني: تعذر قراءة ARP من الراوتر: {e}")

    # مصدر 2: جدول ARP المحلي (على الأقل يعطي رؤية محلية)
    try:
        for ip, mac in (_arp_table() or {}).items():
            mac = _mac_norm(mac)
            if valid_ip(ip) and mac:
                observations.append((ip, mac, "local-arp"))
    except Exception:
        pass

    # MACs معروفة/مسموحة
    known_macs = {_mac_norm(m) for m in (sec.get("ignore_macs") or []) if _mac_norm(m)}
    try:
        for r in db_exec("SELECT mac FROM known_macs WHERE known=1"):
            if r and r[0]:
                known_macs.add(_mac_norm(r[0]))
    except Exception:
        pass
    try:
        for r in db_exec("SELECT mac FROM wifi_clients"):
            if r and r[0]:
                known_macs.add(_mac_norm(r[0]))
    except Exception:
        pass
    # أي MAC شوهد سابقاً في الأجهزة المكتشفة/الأرصدة؟ لا يوجد حقل mac في CSV حالياً.
    # نعتبر أسماء الأجهزة المعروفة "مسموحة" حسب IP فقط أدناه.

    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    known_ips = {d.get("ip") for d in devs if valid_ip(d.get("ip", ""))}
    ip_to_name = {d.get("ip"): d.get("name") for d in devs if valid_ip(d.get("ip", ""))}

    # تجميع IP -> MACs
    ip_macs = {}
    for ip, mac, _source in observations:
        ip_macs.setdefault(ip, set()).add(mac)

    findings = []
    conflicts = SECURITY_STATE.setdefault("conflicts", {})
    new_macs = SECURITY_STATE.setdefault("new_macs", {})
    bindings = SECURITY_STATE.setdefault("bindings", {})  # ip -> {mac,last_seen}
    sensitive = sec.get("sensitive_subnets") or []

    # تعارض IP: أكثر من MAC لنفس IP
    if sec.get("alert_ip_conflict", True):
        for ip, macs in sorted(ip_macs.items()):
            if len(macs) < 2:
                # إذا IP معروف لجهاز لكن MAC مختلف تماماً ولم نعرف MAC الجهاز، لا نحكم بتعارض
                continue
            key = "ip_conflict:" + ip
            mac_list = ", ".join(sorted(macs))
            first = conflicts.get(key, now)
            conflicts[key] = first
            msg = f"تعارض IP محتمل: {ip} يستخدم أكثر من MAC"
            detail = f"MACs: {mac_list}" + (f" | الجهاز المعروف: {ip_to_name.get(ip)}" if ip_to_name.get(ip) else "")
            findings.append({"key": key, "type": "ip_conflict", "severity": "critical",
                             "name": ip_to_name.get(ip) or ip, "ip": ip,
                             "group": "أمن الشبكة", "message": msg, "detail": detail,
                             "since": first})
            last_n = float(new_macs.get(key + ":notify") or 0)
            if now - last_n >= cooldown:
                notify(f"🛡️ {msg}\n{detail}", "security")
                log_event(now, ip_to_name.get(ip) or ip, ip, "ip_conflict")
                new_macs[key + ":notify"] = now

    # تغيّر ربط IP->MAC لجهاز معروف أو ضمن نطاق حساس (اشتباه ARP spoofing / تغيير جهاز)
    if sec.get("alert_mac_change", True):
        for ip, macs in sorted(ip_macs.items()):
            if len(macs) != 1:
                continue
            mac = next(iter(macs))
            prev = bindings.get(ip) or {}
            prev_mac = _mac_norm(prev.get("mac"))
            is_sensitive = _in_sensitive_subnet(ip, sensitive)
            is_known_ip = ip in known_ips
            if prev_mac and prev_mac != mac and (is_sensitive or is_known_ip):
                key = "mac_change:" + ip
                first = conflicts.get(key, now)
                conflicts[key] = first
                msg = f"تغيّر MAC المرتبط بعنوان حساس: {ip}"
                detail = f"السابق: {prev_mac} | الحالي: {mac}" + (f" | الجهاز المعروف: {ip_to_name.get(ip)}" if ip_to_name.get(ip) else "")
                findings.append({"key": key, "type": "mac_change", "severity": "critical",
                                 "name": ip_to_name.get(ip) or ip, "ip": ip,
                                 "group": "أمن الشبكة", "message": msg, "detail": detail,
                                 "since": first})
                last_n = float(new_macs.get(key + ":notify") or 0)
                if now - last_n >= cooldown:
                    notify(f"🛡️ {msg}\n{detail}", "security")
                    log_event(now, ip_to_name.get(ip) or ip, ip, "mac_change")
                    new_macs[key + ":notify"] = now
            # تعلم الربط الحالي (بعد التقييم)
            bindings[ip] = {"mac": mac, "last_seen": now}

    # MAC جديد في نطاق حساس
    if sec.get("alert_new_mac", True) and sensitive:
        for ip, mac, source in observations:
            if not _in_sensitive_subnet(ip, sensitive):
                continue
            if mac in known_macs:
                continue
            # إذا IP نفسه جهاز معروف بالمراقبة، تجاهل (قد يكون MAC غير معروف لدينا لكن الجهاز مسجل)
            if ip in known_ips:
                continue
            key = "new_mac:" + mac
            first = new_macs.get(key, now)
            new_macs[key] = first
            findings.append({"key": key, "type": "new_mac", "severity": "warning",
                             "name": ip, "ip": ip, "group": "أمن الشبكة",
                             "message": f"جهاز/عنوان MAC جديد في نطاق حساس: {ip}",
                             "detail": f"MAC: {mac} | المصدر: {source} | النطاق حساس",
                             "since": first})
            last_n = float(new_macs.get(key + ":notify") or 0)
            if now - last_n >= cooldown:
                notify(f"🛡️ جهاز جديد غير معروف في نطاق حساس\nIP: {ip}\nMAC: {mac}\nالمصدر: {source}", "security")
                log_event(now, ip, ip, "new_mac")
                new_macs[key + ":notify"] = now

    # تنظيف حالات لم تعد موجودة
    active_keys = {f["key"] for f in findings}
    for k in list(conflicts.keys()):
        if k not in active_keys:
            conflicts.pop(k, None)

    SECURITY_STATE["findings"] = findings
    return findings


def discover_loop():
    time.sleep(20)
    last = 0.0
    while True:
        try:
            disc_on = RUNTIME.get_disc_on() if RUNTIME is not None else DISC_ON
            mins = _as_float(DISC.get("auto_minutes", 30), 30, 0)
            if disc_on and mins > 0 and (last == 0 or time.time() - last >= mins * 60):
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
            disc_on = RUNTIME.get_disc_on() if RUNTIME is not None else DISC_ON
            ros_next = (SOURCE_HEALTH.get("routeros") or {}).get("next_attempt_at") or 0
            if disc_on and time.time() >= ros_next:
                LAST_ROS_WIFI["at"] = time.time()
                n = routeros_wifi_sync()
                if n:
                    log(f"RouterOS: حُدّث {n} عميل واي فاي")
        except Exception as e:
            log(f"تعذر جلب عملاء RouterOS: {e}")
        try:
            unifi = CFG.get("unifi") if isinstance(CFG, dict) else None
            unifi_next = (SOURCE_HEALTH.get("unifi") or {}).get("next_attempt_at") or 0
            if (isinstance(unifi, dict) and unifi.get("enabled")
                    and time.time() >= unifi_next):
                LAST_UNIFI_WIFI["at"] = time.time()
                n = unifi_wifi_sync()
                if n:
                    log(f"UniFi: حُدّث {n} عميل واي فاي")
        except Exception as e:
            log(f"تعذر جلب عملاء UniFi: {e}")
        time.sleep(10)


def cmd_discover():
    disc_on = RUNTIME.get_disc_on() if RUNTIME is not None else DISC_ON
    if not disc_on:
        missing = ", ".join(_discover_missing()) or "غير معروف"
        print("أكمل قسم discover.router في config.yaml أولاً. الحقول الناقصة: " + missing)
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
                nets.add(".".join(ip.split(".")[:3]) + ".0/24")
    except OSError:
        pass
    return sorted(nets)


def subnet_prefix(value):
    parts = str(value).strip().split(".")
    if len(parts) >= 3:
        return ".".join(parts[:3])
    return str(value).strip().rstrip(".")


def _normalize_scan_target(value):
    """يحوّل إدخال نطاق (CIDR أو بادئة قديمة) إلى (label, [ips])."""
    raw = str(value or "").strip()
    if not raw:
        return None, []
    # صيغة قديمة: 192.168.1 أو 192.168.1.0
    if "/" not in raw:
        prefix = subnet_prefix(raw)
        if _valid_subnet(prefix):
            label = prefix + ".0/24"
            return label, [f"{prefix}.{i}" for i in range(1, 255)]
        return None, []
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        return None, []
    if net.version != 4:
        return None, []
    # حماية من نطاقات ضخمة
    if net.num_addresses > 4096:
        net = ipaddress.ip_network(f"{net.network_address}/20", strict=False)
    hosts = [str(ip) for ip in net.hosts()]
    if not hosts and net.num_addresses == 1:
        hosts = [str(net.network_address)]
    return str(net), hosts


def _effective_subnets():
    """يعيد تسميات النطاقات الفعلية للفحص (للعرض والإعدادات)."""
    raw = SCAN.get("subnets") or local_subnets()
    out = []
    seen = set()
    for item in raw:
        label, ips = _normalize_scan_target(item)
        if label and ips and label not in seen:
            out.append(label)
            seen.add(label)
    return out


def _scan_target_ips():
    raw = SCAN.get("subnets") or local_subnets()
    labels, ips = [], []
    seen_label, seen_ip = set(), set()
    for item in raw:
        label, targets = _normalize_scan_target(item)
        if not label or not targets or label in seen_label:
            continue
        labels.append(label)
        seen_label.add(label)
        for ip in targets:
            if ip not in seen_ip:
                ips.append(ip)
                seen_ip.add(ip)
    return labels, ips


def _arp_table():
    """يحاول قراءة جدول ARP/Neighbor المحلي: {ip: mac}."""
    table = {}
    cmds = [["arp", "-a"]]
    if os.name != "nt":
        cmds = [["ip", "neigh"], ["arp", "-an"], ["arp", "-a"]]
    for cmd in cmds:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=10, encoding="utf-8", errors="ignore")
        except Exception:
            continue
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        for ip, mac in re.findall(
                r"(\d{1,3}(?:\.\d{1,3}){3})[^\n\r]*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})",
                out):
            norm = ":".join(mac.lower().replace("-", ":").split(":"))
            if norm != "00:00:00:00:00:00":
                table.setdefault(ip, norm)
        if table:
            return table
    return table


OUI_HINTS = {
    "00:0c:42": ("mikrotik", "MikroTik"), "08:55:31": ("mikrotik", "MikroTik"),
    "18:fd:74": ("mikrotik", "MikroTik"), "2c:c8:1b": ("mikrotik", "MikroTik"),
    "48:8f:5a": ("mikrotik", "MikroTik"), "64:d1:54": ("mikrotik", "MikroTik"),
    "b8:69:f4": ("mikrotik", "MikroTik"), "dc:2c:6e": ("mikrotik", "MikroTik"),
    "d4:ca:6d": ("mikrotik", "MikroTik"), "e4:8d:8c": ("mikrotik", "MikroTik"),
    "00:18:f6": ("dvr", "DVR"), "44:19:b6": ("dvr", "DVR"), "c0:56:e3": ("dvr", "DVR"),
    "bc:ad:28": ("dvr", "DVR"), "54:c4:15": ("camera", "Hikvision"),
    "c4:2f:90": ("camera", "Dahua"), "3c:ef:8c": ("camera", "Dahua"),
    "a4:14:37": ("camera", "Dahua"), "e0:50:8b": ("camera", "ZKTeco/Camera"),
    "00:80:f0": ("printer", "Printer"), "00:1b:a9": ("printer", "Printer"),
    "00:21:b7": ("printer", "Printer"), "3c:2a:f4": ("printer", "Printer"),
    "00:1e:58": ("camera", "D-Link/Camera"), "28:10:7b": ("camera", "D-Link/Camera"),
    "f0:7d:68": ("camera", "D-Link/Camera"), "24:5a:4c": ("switch", "Ubiquiti"),
    "74:83:c2": ("switch", "Ubiquiti"), "b4:fb:e4": ("switch", "Ubiquiti"),
    "00:27:22": ("switch", "Ubiquiti"),
}


def _vendor_from_mac(mac):
    mac = str(mac or "").lower().replace("-", ":")
    if len(mac) < 8:
        return "", ""
    prefix = ":".join(mac.split(":")[:3])
    return OUI_HINTS.get(prefix, ("", ""))


def _snmp_identity(ip, timeout=1.0):
    """يحاول قراءة sysDescr سريعاً لتحديد نوع الجهاز."""
    if not SNMP_ON:
        return "", ""
    try:
        community = str(SNMP.get("community") or "public")
        port = _as_int(SNMP.get("port", 161), 161, 1)
        client = SNMPClient(ip, community=community, port=port, timeout=timeout, retries=0,
                            require_v3=bool(SNMP.get("require_v3", False)))
        res = client.get(["1.3.6.1.2.1.1.1.0"])
        descr = str((res or {}).get("1.3.6.1.2.1.1.1.0") or "").lower()
    except Exception:
        return "", ""
    if not descr:
        return "", ""
    if "mikrotik" in descr or "routeros" in descr:
        return "mikrotik", "SNMP: MikroTik/RouterOS"
    if "hikvision" in descr:
        return "camera", "SNMP: Hikvision"
    if "dahua" in descr:
        return "camera", "SNMP: Dahua"
    if "camera" in descr or "ipc" in descr or "nvr" in descr or "dvr" in descr:
        return "camera", "SNMP: camera/DVR"
    if "printer" in descr or "laserjet" in descr or "jetdirect" in descr:
        return "printer", "SNMP: printer"
    if "switch" in descr:
        return "switch", "SNMP: switch"
    if "router" in descr:
        return "router", "SNMP: router"
    return "", "SNMP: " + descr[:60]


def _guess_device_kind(ip, ports, mac):
    ports_set = set(ports or [])
    kind, prefix = _guess_kind(sorted(ports_set))
    reason = "المنافذ المفتوحة" if ports_set else "ظهر في الفحص (ping)"
    vendor_kind, vendor = _vendor_from_mac(mac)
    if vendor_kind:
        kind, prefix, reason = vendor_kind, vendor, f"MAC: {vendor}"
    # SNMP gives strongest identity when available
    snmp_kind, snmp_reason = _snmp_identity(ip)
    if snmp_kind:
        kind = snmp_kind
        reason = snmp_reason
        prefix = {"camera": "CAM", "printer": "Printer", "switch": "Switch",
                  "mikrotik": "MikroTik", "router": "Router", "dvr": "DVR"}.get(kind, prefix)
    elif kind == "device" and 161 in ports_set:
        # SNMP port open but no description: likely network device
        kind, prefix, reason = "switch", "Switch", "منفذ SNMP مفتوح"
    return kind, prefix, reason, vendor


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
    """فحص نطاقات الشبكة: ping ثم منافذ/ MAC/هوية. يرجع المراقَب والجديد معاً."""
    labels, targets = _scan_target_ips()
    local_ips = set(lan_ips())
    arp = _arp_table()
    with LOCK:
        known = {d["ip"]: d for d in DEVS.values()}
        taken_names = set(DEVS)
        default_parent = next((d["name"] for d in DEVS.values() if d["kind"] == "router"), "")
    targets = [ip for ip in targets if ip not in local_ips]
    with SCAN_LOCK:
        SCAN_STATE.update(total=len(targets), done=0, alive=0,
                          results=[], subnets=labels, error="")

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

    # refresh ARP after ping to catch newly seen hosts
    arp_after = _arp_table()
    arp_after.update({k: v for k, v in arp.items() if k not in arp_after})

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
        mac = arp_after.get(ip) or arp.get(ip) or ""
        existing = known.get(ip)
        if existing:
            results.append({
                "ip": ip, "name": existing["name"], "kind": existing["kind"],
                "group": existing["group"], "parent": existing["parent"],
                "rtt": rtt, "ports": ports, "known": True, "mac": mac,
                "vendor": "", "reason": "مضاف مسبقاً",
            })
            continue
        kind, prefix, reason, vendor = _guess_device_kind(ip, ports, mac)
        a = ip.split(".")
        name = f"{prefix}-{a[2]}-{a[3]}"
        while name in taken_names:
            name += "_"
        taken_names.add(name)
        results.append({
            "ip": ip, "name": name, "kind": kind,
            "group": _group_for_kind(kind), "parent": default_parent,
            "rtt": rtt, "ports": ports, "known": False,
            "mac": mac, "vendor": vendor, "reason": reason,
        })
    with SCAN_LOCK:
        SCAN_STATE["results"] = results
        SCAN_STATE["finished"] = time.time()
        SCAN_STATE["subnets"] = labels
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


# مفاتيح تُكتب صراحةً في render_config مع تعليقاتها؛ كل ما عداها يجب أن
# يبقى محفوظاً عند الحفظ بدل أن يختفي بصمت (أقسام معروفة غير مكتوبة هنا
# مثل unifi/agents/auto_remediation، ومفاتيح فرعية مثل snmp.v3، وأي
# مفاتيح مجهولة أضافها المستخدم يدوياً).
_RENDERED_KEYS = {
    "telegram": {"token", "chat_ids"},
    "notifications": set(NOTIF_KEYS),
    "dashboard": {"host", "port", "password", "viewer_password",
                  "operator_password", "mfa_secret", "basic_auth_enabled",
                  "live_seconds", "auth_max_fails", "auth_block_seconds",
                  "tls_cert", "tls_key"},
    "snmp": {"enabled", "community", "port", "timeout", "retries",
             "poll_seconds", "workers", "device_deadline_seconds",
             "failure_backoff_seconds", "failure_backoff_max_seconds",
             "history_points", "cpu_warn", "mem_warn",
             "rtt_warn", "sfp_rx_min", "alert_cooldown_minutes"},
    "metrics": {"enabled", "sample_seconds", "keep_days", "rollup_enabled",
                "rollup_keep_days"},
    "database": {"driver", "sqlite_path", "postgres", "backup"},
    "webhook": {"enabled", "url", "slack_url", "teams_url", "secret", "kinds"},
    "email": {"enabled", "host", "port", "user", "password", "from", "to",
              "tls", "ssl"},
    "discover": {"router", "auto_minutes", "exclude_interfaces",
                 "only_interfaces", "port_map", "new_group", "max_new_per_run"},
    "scan": {"subnets", "auto_minutes"},
}
_RENDERED_NESTED_KEYS = {
    ("database", "postgres"): {"host", "port", "dbname", "user", "password",
                               "sslmode", "bin_dir", "watchdog",
                               "watchdog_seconds", "data_dir", "pool_size"},
    ("database", "backup"): {"enabled", "dir", "interval_hours", "keep_daily",
                             "keep_weekly", "keep_monthly", "external",
                             "external_keep"},
    ("discover", "router"): {"host", "user", "password", "port"},
}
_RENDERED_TOP_KEYS = set(_RENDERED_KEYS) | {
    "check_interval", "fail_threshold", "workers", "check_timeout_seconds",
    "events_retention_days", "heartbeat_hour", "language",
}


def _extra_config_values(cfg, defaults, rendered, path=(), present=frozenset()):
    """قيم غير مكتوبة صراحةً: موجودة أصلاً في الملف، أو مختلفة عن
    الافتراضي، أو مجهولة. الافتراضي غير المضبوط لا يُجسَّد في الملف."""
    extra = {}
    if not isinstance(cfg, dict):
        return extra
    defaults = defaults if isinstance(defaults, dict) else {}
    for key, value in cfg.items():
        if key in rendered or str(key).startswith("_"):
            continue
        dotted = ".".join(path + (str(key),))
        if dotted in present:
            extra[key] = value
        elif key not in defaults or defaults[key] != value:
            extra[key] = value
    return extra


def _dump_extra_yaml(extra, indent):
    if not extra:
        return []
    text = yaml.safe_dump(extra, allow_unicode=True, sort_keys=False,
                          default_flow_style=False)
    pad = " " * indent
    return [pad + line if line.strip() else line
            for line in text.rstrip("\n").split("\n")]


def render_config(cfg):
    """يكتب config.yaml مع الشرح.

    ملاحظة: هذه الدالة مُسلسِل (serializer) فقط؛ تكتب القيم كما هي. تجزئة
    كلمات المرور تتم قبل الحفظ (مثلاً في /api/settings أو ترحيل تسجيل الدخول).
    """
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
        "\x00extra:telegram",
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
        "\x00extra:notifications",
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
        f"  basic_auth_enabled: {str(bool(d.get('basic_auth_enabled', True))).lower()}   # Basic Auth للتكاملات (يفضّل تعطيله مع API tokens)",
        f"  live_seconds: {d['live_seconds']}      # تحديث الصفحة كل كم ثانية",
        f"  auth_max_fails: {d['auth_max_fails']}   # محاولات دخول فاشلة قبل الحظر المؤقت",
        f"  auth_block_seconds: {d['auth_block_seconds']}   # مدة الحظر بالثواني",
        f"  tls_cert: {_yaml_str(d['tls_cert'])}   # مسار شهادة HTTPS (.pem)",
        f"  tls_key: {_yaml_str(d['tls_key'])}   # مسار المفتاح الخاص (.pem)",
        "\x00extra:dashboard",
        "",
        f"heartbeat_hour: {hb}      # ساعة التقرير اليومي (0-23)، null لإلغائه",
        f"language: {cfg['language']}           # لغة الخادم والتنبيهات والتقارير والتصدير: ar أو en",
        "",
        "# مراقبة SNMP للسويتشات والراوترات ونقاط الوصول (v2c)",
        "snmp:",
        f"  enabled: {str(cfg['snmp']['enabled']).lower()}",
        f"  community: {_yaml_str(cfg['snmp']['community'])}   # يفضّل مجتمع قراءة فقط",
        f"  port: {cfg['snmp']['port']}",
        f"  timeout: {cfg['snmp']['timeout']}",
        f"  retries: {cfg['snmp']['retries']}",
        f"  poll_seconds: {cfg['snmp']['poll_seconds']}   # كل كم ثانية يُستعلم عن الأجهزة",
        f"  workers: {cfg['snmp']['workers']}   # استعلامات SNMP متوازية (1-64)",
        f"  device_deadline_seconds: {cfg['snmp']['device_deadline_seconds']}   # مهلة إجمالية للجهاز الواحد (0 = تعطيل)",
        f"  failure_backoff_seconds: {cfg['snmp']['failure_backoff_seconds']}   # تراجع أولي بعد فشل جهاز (يتضاعف مع jitter، 0 = تعطيل)",
        f"  failure_backoff_max_seconds: {cfg['snmp']['failure_backoff_max_seconds']}   # سقف التراجع",
        f"  history_points: {cfg['snmp']['history_points']}   # عدد نقاط رسم الحركة في الذاكرة",
        f"  cpu_warn: {cfg['snmp']['cpu_warn']}   # نسبة CPU التي تُطلق تنبيهاً",
        f"  mem_warn: {cfg['snmp']['mem_warn']}   # نسبة الذاكرة التي تُطلق تنبيهاً",
        f"  rtt_warn: {cfg['snmp']['rtt_warn']}   # تأخير الاتصال (ms) الذي يُطلق تنبيهاً",
        f"  sfp_rx_min: {cfg['snmp']['sfp_rx_min']}   # حد إنذار ضعف استقبال SFP (dBm)",
        f"  alert_cooldown_minutes: {cfg['snmp']['alert_cooldown_minutes']}   # منع تكرار نفس التنبيه",
        "\x00extra:snmp",
        "",
        "# السجل التاريخي والتقارير (SLA) — تُحفظ في قاعدة البيانات المضبوطة",
        "metrics:",
        f"  enabled: {str(cfg['metrics']['enabled']).lower()}",
        f"  sample_seconds: {cfg['metrics']['sample_seconds']}   # كل كم ثانية تُحفظ نقطة قياس لكل جهاز",
        f"  keep_days: {cfg['metrics']['keep_days']}   # مدة الاحتفاظ بالتفاصيل (أيام)",
        f"  rollup_enabled: {str(cfg['metrics']['rollup_enabled']).lower()}",
        f"  rollup_keep_days: {cfg['metrics']['rollup_keep_days']}   # مدة الاحتفاظ بالمتوسطات الساعية",
        "\x00extra:metrics",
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
        "\x00extra:database.postgres",
        "  backup:",
        f"    enabled: {str(bk['enabled']).lower()}",
        f"    dir: {_yaml_str(bk['dir'])}   # نسبي لمجلد نبض أو مسار مطلق",
        f"    interval_hours: {bk['interval_hours']}   # نسخة تلقائية كل كم ساعة",
        f"    keep_daily: {bk['keep_daily']}   # أحدث نسخة يتم الاحتفاظ بها",
        f"    keep_weekly: {bk['keep_weekly']}   # نسخ أسبوعية إضافية",
        f"    keep_monthly: {bk['keep_monthly']}   # نسخ شهرية إضافية",
        f"    external: {_yaml_str(bk.get('external') or '')}   # مجلد خارجي (شبكة/SMB) لمزامنة النسخ",
        f"    external_keep: {bk.get('external_keep', 30)}   # عدد النسخ المحفوظة خارجياً",
        "\x00extra:database.backup",
        "\x00extra:database",
        "",
        "# إشعارات Webhook (JSON) — تعمل إلى جانب تيليجرام والبريد",
        "webhook:",
        f"  enabled: {str(cfg['webhook']['enabled']).lower()}",
        f"  url: {_yaml_str(cfg['webhook']['url'])}   # مثلاً: https://hooks.example.com/nabd",
        f"  slack_url: {_yaml_str(cfg['webhook'].get('slack_url') or '')}   # Slack Incoming Webhook (اختياري)",
        f"  teams_url: {_yaml_str(cfg['webhook'].get('teams_url') or '')}   # Microsoft Teams Incoming Webhook (اختياري)",
        f"  secret: {_yaml_str(cfg['webhook']['secret'])}   # يُوقّع به الطلب HMAC-SHA256 (اختياري)",
        f"  kinds: [{', '.join(cfg['webhook']['kinds'])}]   # فارغ = كل أنواع الإشعارات",
        "\x00extra:webhook",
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
        "\x00extra:email",
        "",
        "# الاكتشاف التلقائي للأجهزة من الراوتر المايكروتك (اختياري)",
        "discover:",
        "  router:",
        f"    host: {_yaml_str(dr['host'])}        # عنوان راوترك — اكتبه بنفسك",
        f"    user: {_yaml_str(dr['user'])}",
        f"    password: {_yaml_str(dr['password'])}   # كلمة مرور مستخدم قراءة فقط",
        f"    port: {dr['port']}",
        "\x00extra:discover.router",
        f"  auto_minutes: {disc['auto_minutes']}                    # إعادة الاكتشاف كل كم دقيقة (0 = إيقاف)",
        f"  exclude_interfaces: {excludes}",
        f"  only_interfaces: {only}                 # فارغ = كل الشبكات الداخلية",
        f"  port_map: {ports}",
        f"  new_group: {_yaml_str(disc['new_group'])}                  # مجموعة الأجهزة المكتشفة",
        f"  max_new_per_run: {disc['max_new_per_run']}",
        "\x00extra:discover",
        "",
        "# الفحص الذاتي من السيرفر (بدون إعداد على الراوتر): python nabd.py --scan",
        "scan:",
        f"  subnets: {subnets}   # فارغ = يكتشف شبكات هذا الجهاز تلقائياً",
        f"  auto_minutes: {scan['auto_minutes']}        # 0 = يدوي فقط",
        "\x00extra:scan",
        "",
    ]
    defaults = _normalize_config({})
    present = frozenset(str(x) for x in cfg.get("_present_paths") or [])
    rendered_lines = []
    for line in lines:
        if not line.startswith("\x00extra:"):
            rendered_lines.append(line)
            continue
        path = tuple(line.split(":", 1)[1].split("."))
        section, section_defaults = cfg, defaults
        for part in path:
            section = (section or {}).get(part) if isinstance(section, dict) else None
            section_defaults = ((section_defaults or {}).get(part)
                                if isinstance(section_defaults, dict) else None)
        rendered = (_RENDERED_NESTED_KEYS.get(path) if len(path) > 1
                    else _RENDERED_KEYS.get(path[0], set()))
        extra = _extra_config_values(section, section_defaults, rendered or set(), path, present)
        rendered_lines.extend(_dump_extra_yaml(extra, 2 * len(path)))
    top_extra = _extra_config_values(cfg, defaults, _RENDERED_TOP_KEYS, (), present)
    if top_extra:
        rendered_lines.append("# أقسام إضافية محفوظة كما هي عند الحفظ من اللوحة")
        rendered_lines.extend(_dump_extra_yaml(top_extra, 0))
        rendered_lines.append("")
    return "\n".join(rendered_lines)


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
        "check_interval": RUNTIME.get_interval() if RUNTIME is not None else INTERVAL,
        "fail_threshold": RUNTIME.get_thresh() if RUNTIME is not None else THRESH,
        "workers": RUNTIME.get_workers() if RUNTIME is not None else WORKERS,
        "events_retention_days": RUNTIME.get_events_keep_days() if RUNTIME is not None else EVENTS_KEEP_DAYS,
        "dashboard": {"host": host, "port": port, "password": pw,
                      "live_seconds": RUNTIME.get_live_seconds() if RUNTIME is not None else LIVE_SECONDS,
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
    tg_on = RUNTIME.get_tg_on() if RUNTIME is not None else TG_ON
    chats = RUNTIME.chats if RUNTIME is not None else CHATS
    if not tg_on:
        print("أكمل token و chat_ids في config.yaml (أو استخدم NABD_TELEGRAM_TOKEN)")
        return
    for c in chats:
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
    interval = RUNTIME.get_interval() if RUNTIME is not None else INTERVAL
    thresh = RUNTIME.get_thresh() if RUNTIME is not None else THRESH
    workers = RUNTIME.get_workers() if RUNTIME is not None else WORKERS
    probe_timeout = RUNTIME.get_probe_timeout() if RUNTIME is not None else PROBE_TIMEOUT
    metrics_keep_days = RUNTIME.get_metrics_keep_days() if RUNTIME is not None else METRICS_KEEP_DAYS
    events_keep_days = RUNTIME.get_events_keep_days() if RUNTIME is not None else EVENTS_KEEP_DAYS
    print(f"  devices.csv: {len(devs)} جهاز")
    print(f"  فترة الفحص: {interval} ثانية | حد الفشل: {thresh} | العمال: {workers}")
    print(f"  مهلة الفحص: {probe_timeout} ثانية | تفاصيل القياسات: {metrics_keep_days} يوم")
    print(f"  الاحتفاظ بالأحداث: {events_keep_days} يوم")
    tg_on = RUNTIME.get_tg_on() if RUNTIME is not None else TG_ON
    chats = RUNTIME.chats if RUNTIME is not None else CHATS
    snmp_on = RUNTIME.get_snmp_on() if RUNTIME is not None else SNMP_ON
    disc_on = RUNTIME.get_disc_on() if RUNTIME is not None else DISC_ON
    dash_pw_set = bool(RUNTIME.get_dash_pw() if RUNTIME is not None else DASH_PW)
    print(f"  تيليجرام: {'مفعّل (' + str(len(chats)) + ' محادثة)' if tg_on else 'غير مفعّل'}")
    print(f"  كلمة مرور اللوحة: {'مفعّلة' if dash_pw_set else 'غير مفعّلة (تحذير)'}")
    print(f"  الاكتشاف من الراوتر: {'مفعّل' if disc_on else 'غير مفعّل'}")
    print(f"  SNMP: {'مفعّل' if snmp_on else 'غير مفعّل'} | المجتمع: {SNMP.get('community', 'public')} | "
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
        for (label, ip), (_name, result) in zip(checks, results, strict=False):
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
        serve(app, host=DASH_HOST, port=DASH_PORT, threads=32, connection_limit=200, channel_timeout=120)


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
    bootstrap()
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
    if os.environ.get("NABD_DEMO") == "1" and not DEVS:
        from backend.services.demo import seed_demo
        seeded = seed_demo(add_device, list(DEVS))
        DEVS.update(load_devices())
        log(f"وضع العرض التجريبي: زُرع {seeded} جهاز عيّنة.")
    if not DEVS:
        log("لا توجد أجهزة بعد — أضفها من اللوحة بزر «＋ إضافة جهاز».")
        if not os.path.exists(DEVICES_PATH):
            try:
                _write_csv_rows([], list(CSV_FIELDS))
            except OSError as e:
                log(f"تعذر إنشاء devices.csv: {e}")

    tg_on = RUNTIME.get_tg_on() if RUNTIME is not None else TG_ON
    if not tg_on:
        log("تنبيه: تيليجرام غير مفعّل (أكمل config.yaml). الإشعارات ستظهر في هذه النافذة فقط.")
    if not DASH_PW and DASH_HOST in ("0.0.0.0", "::"):
        log("تحذير: لوحة التحكم مفتوحة لكل من يصل للشبكة بدون كلمة مرور. عيّن dashboard.password.")
    _security_warnings()

    threading.Thread(target=db_watchdog_loop, daemon=True, name="db-watchdog").start()
    threading.Thread(target=tg_worker, daemon=True, name="telegram").start()
    threading.Thread(target=email_worker, daemon=True, name="email").start()
    threading.Thread(target=webhook_worker, daemon=True, name="webhook").start()
    threading.Thread(target=sms_worker, daemon=True, name="sms").start()
    threading.Thread(target=monitor_loop, daemon=True, name="monitor").start()
    threading.Thread(target=discover_loop, daemon=True, name="discover").start()
    threading.Thread(target=scan_loop, daemon=True, name="scan").start()
    threading.Thread(target=snmp_loop, daemon=True, name="snmp").start()
    threading.Thread(target=tg_command_loop, daemon=True, name="telegram-commands").start()
    try:
        start_passive_monitoring()
    except Exception as e:
        log(f"تعذر بدء المراقبة السلبية: {e}")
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


# أسماء الحالة التي تُنتجها bootstrap(). الوصول إليها قبل التهيئة يشغّلها تلقائياً
# للحفاظ على توافق ``import nabd; nabd.app`` وتحميل الوحدات القديمة.
_LAZY_NAMES = frozenset(['AUTH_BLOCK_SECONDS', 'AUTH_FAILS', 'AUTH_FAIL_LOCK', 'AUTH_MAX_FAILS', 'AUTH_WINDOW_SECONDS', 'BASIC_AUTH_ENABLED', 'CFG', 'CFG_LOCK', 'CHATS', 'COLLECTOR_PUBLISHER', 'COLLECTOR_SERVICE', 'DASH', 'DASH_HOST', 'DASH_PORT', 'DASH_PW', 'DBM', 'DISC', 'DISCOVER_LOCK', 'DISC_ON', 'EMAIL', 'EMAILQ', 'EMAIL_MAX_QUEUE', 'ESCALATION_POLICIES', 'ESCALATION_STATE', 'ESC_LOCK', 'EVENTS_KEEP_DAYS', 'HB_HOUR', 'HOOKQ', 'HOOK_MAX_QUEUE', 'INTERVAL', 'LAST_SAMPLE', 'LIVE_SECONDS', 'MAINT_LOCK', 'METRICS', 'METRICS_KEEP_DAYS', 'METRICS_ON', 'METRICS_ROLLUP_KEEP_DAYS', 'METRICS_ROLLUP_ON', 'METRICS_STEP', 'MFA_SECRET', 'NOTIF', 'NOTIF_TEMPLATES', 'OPERATOR_PW', 'PING_INTERVAL', 'PING_SAMPLES', 'PING_TIMEOUT', 'PING_TRACKER', 'PROBE_DNS', 'PROBE_HTTP', 'PROBE_PING', 'PROBE_TCP', 'PROBE_TIMEOUT', 'RETENTION', 'RUNTIME', 'SAMPLE_STORE', 'SCAN', 'SCAN_LOCK', 'SCAN_STATE', 'SESSIONS', 'SNMP', 'SNMP_ALERTS', 'SNMP_HISTORY', 'SNMP_KINDS', 'SNMP_LOCK', 'SNMP_ON', 'SNMP_POLL_LOCK', 'SNMP_POLL_STATE', 'SNMP_PREV', 'SNMP_STATE', 'TG', 'TG_ON', 'THRESH', 'THRESHOLDS_DEFAULTS', 'TLS_CERT', 'TLS_KEY', 'TOKEN', 'TOKEN_OK', 'VIEWER_PW', 'WEBHOOK', 'WEBHOOK_RETRY_BASE_DELAY', 'WEBHOOK_RETRY_MAX', 'WORKERS', '_DR', '_V3', '_env', '_key', 'app'])


_LAZY_NAMES = _LAZY_NAMES | frozenset({
    'NOTIFICATIONS', 'notify', 'tg_send', 'tg_worker', 'email_send',
    'email_worker', 'webhook_send', 'chat_send', 'webhook_worker', 'sms_send', 'sms_worker',
    'email_ready', 'webhook_ready', 'sms_ready', 'webhook_on', 'chat_kinds_on',
})


_LAZY_NAMES = _LAZY_NAMES | frozenset({'ALERT_SERVICE', 'active_alerts'})


def __getattr__(name):
    if name in _LAZY_NAMES:
        bootstrap()
        try:
            return globals()[name]
        except KeyError:
            pass
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nتم إيقاف نبض.")
