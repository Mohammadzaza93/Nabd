# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تهيئة حالة التطبيق المشتركة مرة واحدة.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). الدالة تُنشئ وتكتب عشرات
المتغيرات العامة في فضاء أسماء nabd، لذا تُنفَّذ شيفرتها بذلك الفضاء
نفسه عبر configure(namespace=...) حتى تبقى القراءات والكتابات كما هي.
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



def _init_state():
    fn = _bind(_init_state_impl)
    return fn()


def _init_state_impl():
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
    DASH_HOST = os.environ.get("NABD_HOST") or str(DASH.get("host") or "127.0.0.1")
    DASH_PORT = _as_int(os.environ.get("PORT") or DASH.get("port", 8080), 8080, 1)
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
