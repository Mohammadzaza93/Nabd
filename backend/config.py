# -*- coding: utf-8 -*-
"""أدوات تحميل وتطبيع الإعدادات (مستخرجة من nabd.py ضمن 2.8 PR-1).

يُحافظ على نفس القيم الافتراضية والقواعد الحالية. هذا الـ PR لا يغيّر runtime
ولا يضيف app factory. الدوال `_as_*`, `_norm_hour`, `_normalize_config`
انتقلت حرفياً مع الاحتفاظ بسلوكها.
"""
from __future__ import annotations

import copy
import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

# جذر المشروع، ويُستخدم fallback لمسارات الإعدادات الافتراضية.
_PACKAGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BASE = os.environ.get("NABD_HOME") or _PACKAGE_ROOT

NOTIF_KEYS = ("device_down", "device_up", "internet", "new_device", "daily_report",
              "port_down", "high_cpu", "high_mem", "high_rtt", "sfp_low",
              "custom_sensor", "new_client")


@dataclass(frozen=True)
class Paths:
    base: Path
    config: Path
    devices: Path
    db: Path


def resolve_paths(base=None) -> Paths:
    """يعيد مسارات Nabd. يحترم `base` ثم `NABD_HOME`. لا يقرأ أي ملف."""
    base_path = Path(base or os.environ.get("NABD_HOME") or ".").resolve()
    return Paths(
        base=base_path,
        config=base_path / "config.yaml",
        devices=base_path / "devices.csv",
        db=base_path / "nabd.db",
    )


def load_yaml_config(path) -> dict:
    """يحمّل YAML ويتحقق أن المحتوى قاموس؛ يرفع ValueError للقيم غير الصالحة."""
    with Path(path).open(encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError("config.yaml يجب أن يحتوي على قاموس إعدادات")
    return data


def _load_cfg(config_path, fail=None):
    """تحميل إعدادات YAML. `fail` هو `_fail` في nabd.py (يطبع ويخرج عند الخطأ)."""
    try:
        return load_yaml_config(config_path)
    except FileNotFoundError:
        message = f"لم أجد ملف الإعدادات: {config_path}"
        if fail:
            fail(message)
        raise
    except yaml.YAMLError as e:
        message = f"config.yaml غير صالح: {e}"
        if fail:
            fail(message)
        raise ValueError(message) from e
    except ValueError as e:
        if fail:
            fail(str(e))
        raise


def secret(env_key: str, cfg_value="", sentinel="PUT_") -> str:
    """سرّ اختياري: env يغلب config، وقيم `PUT_...` تعتبر فارغة."""
    value = os.environ.get(env_key, "").strip() or str(cfg_value or "").strip()
    if value.startswith(sentinel):
        return ""
    return value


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





def _norm_hour(value):
    if value is None or value == "":
        return None
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    return value if 0 <= value <= 23 else None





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
    v3 = snmp.get("v3") or {}
    snmp["v3"] = v3
    v3["enabled"] = bool(v3.get("enabled", False))
    v3["user"] = str(v3.get("user") or "").strip()
    v3["auth_protocol"] = str(v3.get("auth_protocol") or "sha").strip().lower()
    v3["auth_password"] = str(v3.get("auth_password") or "")
    v3["priv_protocol"] = str(v3.get("priv_protocol") or "aes128").strip().lower()
    v3["priv_password"] = str(v3.get("priv_password") or "")
    level = str(v3.get("security_level") or "authPriv").strip()
    v3["security_level"] = level if level in ("noAuthNoPriv", "authNoPriv", "authPriv") else "authPriv"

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
    dbc["sqlite_path"] = str(dbc.get("sqlite_path") or os.path.join(_BASE, "nabd.db"))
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


