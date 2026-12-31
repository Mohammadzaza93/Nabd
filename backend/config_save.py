# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""حفظ ملف الإعدادات ومزامنة قيم runtime.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). تُنفَّذ شيفرتها بفضاء أسماء
nabd نفسه عبر configure(namespace=...) حتى تقرأ الحالة الحية دائماً.
"""
import types

_NAMESPACE = None


def configure(*, namespace):
    global _NAMESPACE
    _NAMESPACE = namespace


def save_config_file(*args, **kwargs):
    fn = types.FunctionType(_save_config_file_impl.__code__, _NAMESPACE())
    return fn(*args, **kwargs)


def _sync_runtime_scalars(*args, **kwargs):
    fn = types.FunctionType(__sync_runtime_scalars_impl.__code__, _NAMESPACE())
    return fn(*args, **kwargs)


def _save_config_file_impl(cfg):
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


def __sync_runtime_scalars_impl():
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
