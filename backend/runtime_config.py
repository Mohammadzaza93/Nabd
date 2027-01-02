# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تطبيق إعدادات التشغيل فوراً دون إعادة تشغيل.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). الدالة تكتب عشرات المتغيرات
العامة في فضاء أسماء nabd، لذا تُنفَّذ شيفرتها بذلك الفضاء نفسه عبر
configure(namespace=...) حتى تبقى القراءات والكتابات كما هي تماماً.
"""
import types

_NAMESPACE = None


def configure(*, namespace):
    global _NAMESPACE
    _NAMESPACE = namespace

def _bind(impl):
    """يربط شيفرة التنفيذ بفضاء أسماء nabd مع الحفاظ على القيم الافتراضية."""
    fn = types.FunctionType(impl.__code__, _NAMESPACE(), impl.__name__,
                            impl.__defaults__)
    fn.__kwdefaults__ = impl.__kwdefaults__
    return fn



def apply_runtime_config(cfg):
    fn = _bind(_apply_runtime_config_impl)
    return fn(cfg)


def _apply_runtime_config_impl(cfg):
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
    # منصات الاستضافة المجانية (Render وغيرها) تفرض المنفذ عبر PORT
    DASH_HOST = os.environ.get("NABD_HOST") or str(dash.get("host") or "127.0.0.1")
    DASH_PORT = _as_int(os.environ.get("PORT") or dash.get("port", 8080), 8080, 1)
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
