# -*- coding: utf-8 -*-
"""مسارات الإعدادات (settings) — انتقلت من nabd.py (Batch H).

قراءة/تعديل الإعدادات مع تطبيق فوري حيثما أمكن. القيم القابلة لإعادة الربط
وقت التشغيل تُمرر كدوال GET، والحالة الثابتة تُحقن بأسمائها. الدوال المعرّفة
بعد تسجيل الـ Blueprint تُمرر كأغلفة مؤجّلة.
"""
from __future__ import annotations

import os
import re

from flask import Blueprint, jsonify, request

from backend.config import (NOTIF_KEYS, _as_float, _as_int, _as_range,
                            _norm_hour, _normalize_config)
from backend.core import passwords


def register(app, *, CFG, CFG_LOCK, RUNTIME, VERSION, _write_guard,
             bump_status, log, valid_ip, notif_on, webhook_ready,
             apply_runtime_config, save_config_file,
             _effective_subnets, subnet_prefix, _valid_subnet,
             get_auth_block_seconds, get_auth_max_fails, get_chats,
             get_dash_host, get_dash_port, get_dash_pw, get_disc_on,
             get_events_keep_days, get_hb_hour, get_interval,
             get_live_seconds, get_mfa_secret, get_operator_pw,
             get_probe_timeout, get_tg_on, get_thresh, get_token_ok,
             get_viewer_pw, get_workers, get_basic_auth_enabled=None):
    """سجّل مسارات الإعدادات ويعيد الـ Blueprint."""
    bp = Blueprint("settings", __name__)

    @bp.route("/api/settings", methods=["GET", "PUT"])
    def api_settings():
        if request.method == "GET":
            with CFG_LOCK:
                cfg = _normalize_config(CFG)
            dr = cfg["discover"]["router"]
            return jsonify({
                "monitor": {
                    "check_interval": get_interval(),
                    "fail_threshold": get_thresh(),
                    "workers": get_workers(),
                    "check_timeout_seconds": get_probe_timeout(),
                    "events_retention_days": get_events_keep_days(),
                    "heartbeat_hour": get_hb_hour(),
                    "language": cfg.get("language", "ar"),
                },
                "notifications": {k: notif_on(k) for k in NOTIF_KEYS},
                "telegram": {
                    "has_token": get_token_ok(),
                    "token_from_env": bool(os.environ.get("NABD_TELEGRAM_TOKEN", "").strip()),
                    "chat_ids": list(get_chats()),
                    "enabled": get_tg_on(),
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
                    "enabled": get_disc_on(),
                },
                "dashboard": {
                    "host": get_dash_host(),
                    "port": get_dash_port(),
                    "has_password": bool(get_dash_pw()),
                    "has_viewer_password": bool(get_viewer_pw()),
                    "has_operator_password": bool(get_operator_pw()),
                    "mfa_enabled": bool(get_mfa_secret()),
                    "basic_auth_enabled": bool(get_basic_auth_enabled()) if callable(get_basic_auth_enabled) else True,
                    "password_from_env": bool(os.environ.get("NABD_DASH_PASSWORD", "") or os.environ.get("NABD_DASH_PASSWORD_HASH", "")),
                    "live_seconds": get_live_seconds(),
                    "auth_max_fails": get_auth_max_fails(),
                    "auth_block_seconds": get_auth_block_seconds(),
                },
                "snmp": {
                    "enabled": bool(cfg["snmp"]["enabled"]),
                    "has_community": bool(cfg["snmp"]["community"]),
                    "port": cfg["snmp"]["port"],
                    "timeout": cfg["snmp"]["timeout"],
                    "retries": cfg["snmp"]["retries"],
                    "poll_seconds": cfg["snmp"]["poll_seconds"],
                    "workers": cfg["snmp"].get("workers", 8),
                    "device_deadline_seconds": cfg["snmp"].get("device_deadline_seconds", 60),
                    "failure_backoff_seconds": cfg["snmp"].get("failure_backoff_seconds", 60),
                    "failure_backoff_max_seconds": cfg["snmp"].get("failure_backoff_max_seconds", 900),
                    "cpu_warn": cfg["snmp"]["cpu_warn"],
                    "mem_warn": cfg["snmp"]["mem_warn"],
                    "rtt_warn": cfg["snmp"]["rtt_warn"],
                    "sfp_rx_min": cfg["snmp"]["sfp_rx_min"],
                    "threshold_templates": cfg["snmp"].get("threshold_templates") or {},
                    "history_points": cfg["snmp"]["history_points"],
                    "alert_cooldown_minutes": cfg["snmp"]["alert_cooldown_minutes"],
                    "poll": dict(RUNTIME.snmp_poll_state),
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
                    "whatsapp_url": cfg["webhook"].get("whatsapp_url") or "",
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
                "notification_actions": cfg.get("notification_actions") or [],
                "reports": {
                    "org_name": (cfg.get("reports") or {}).get("org_name",""),
                    "logo_url": (cfg.get("reports") or {}).get("logo_url",""),
                    "schedule_enabled": bool((cfg.get("reports") or {}).get("schedule_enabled", False)),
                    "schedule_frequency": (cfg.get("reports") or {}).get("schedule_frequency", "daily"),
                    "schedule_day_of_week": int((cfg.get("reports") or {}).get("schedule_day_of_week", 0) or 0),
                    "schedule_hour": int((cfg.get("reports") or {}).get("schedule_hour", 8) or 0),
                    "schedule_minute": int((cfg.get("reports") or {}).get("schedule_minute", 0) or 0),
                    "schedule_range": (cfg.get("reports") or {}).get("schedule_range", "24h"),
                    "schedule_channels": list((cfg.get("reports") or {}).get("schedule_channels") or ["email","telegram"]),
                    "schedule_format": (cfg.get("reports") or {}).get("schedule_format", "html"),
                },
                "version": VERSION,
            })

        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        with CFG_LOCK:
            cfg = _normalize_config(CFG)
        old_host, old_port = get_dash_host(), get_dash_port()
        old_pw = (get_dash_pw(), get_viewer_pw(), get_operator_pw())

        mon = data.get("monitor") or {}
        cfg["check_interval"] = _as_int(mon.get("check_interval", get_interval()), get_interval(), 2)
        cfg["fail_threshold"] = _as_int(mon.get("fail_threshold", get_thresh()), get_thresh(), 1)
        cfg["workers"] = min(512, _as_int(mon.get("workers", get_workers()), get_workers(), 1))
        cfg["check_timeout_seconds"] = _as_range(
            mon.get("check_timeout_seconds", get_probe_timeout()), get_probe_timeout(), 0.5, 30)
        cfg["events_retention_days"] = _as_int(
            mon.get("events_retention_days", get_events_keep_days()), get_events_keep_days(), 1)
        cfg["heartbeat_hour"] = _norm_hour(mon.get("heartbeat_hour", get_hb_hour()))
        if "language" in mon:
            cfg["language"] = ("en" if str(mon.get("language") or "ar").strip().lower()
                               in ("en", "eng", "english") else "ar")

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
            cfg["dashboard"]["port"] = _as_int(dash_in.get("port", get_dash_port()), get_dash_port(), 1)
        if "live_seconds" in dash_in:
            cfg["dashboard"]["live_seconds"] = _as_int(
                dash_in.get("live_seconds", get_live_seconds()), get_live_seconds(), 2)
        if "basic_auth_enabled" in dash_in:
            cfg["dashboard"]["basic_auth_enabled"] = bool(dash_in.get("basic_auth_enabled"))
        if "auth_max_fails" in dash_in:
            cfg["dashboard"]["auth_max_fails"] = _as_int(
                dash_in.get("auth_max_fails", get_auth_max_fails()), get_auth_max_fails(), 3)
        if "auth_block_seconds" in dash_in:
            cfg["dashboard"]["auth_block_seconds"] = _as_int(
                dash_in.get("auth_block_seconds", get_auth_block_seconds()), get_auth_block_seconds(), 30)
        password = str(dash_in.get("password") or "")
        viewer = str(dash_in.get("viewer_password") or "")
        operator = str(dash_in.get("operator_password") or "")
        stored_admin = str(cfg["dashboard"].get("password") or "")
        stored_viewer = str(cfg["dashboard"].get("viewer_password") or "")
        stored_operator = str(cfg["dashboard"].get("operator_password") or "")
        # القيم الفعلية قد تكون نصاً صريحاً (إعداد قديم) أو تجزئة pbkdf2،
        # لذلك تُقارن عبر verify_password لا بالمطابقة الحرفية.
        admin_pw = (os.environ.get("NABD_DASH_PASSWORD_HASH", "")
                    or os.environ.get("NABD_DASH_PASSWORD", "")
                    or password or stored_admin)
        viewer_pw = viewer or stored_viewer
        if viewer and not admin_pw:
            return jsonify({"ok": False, "error": "عيّن كلمة مرور المدير قبل كلمة مرور المشاهد"}), 400
        if operator and not admin_pw:
            return jsonify({"ok": False, "error": "عيّن كلمة مرور المدير قبل كلمة مرور المشغّل"}), 400
        if viewer and admin_pw and passwords.verify_password(viewer, admin_pw):
            return jsonify({"ok": False, "error": "كلمة مرور المشاهد يجب أن تختلف عن كلمة مرور المدير"}), 400
        if operator and admin_pw and passwords.verify_password(operator, admin_pw):
            return jsonify({"ok": False, "error": "كلمة مرور المشغّل يجب أن تختلف عن كلمتي المدير والمشاهد"}), 400
        if operator and viewer_pw and passwords.verify_password(operator, viewer_pw):
            return jsonify({"ok": False, "error": "كلمة مرور المشغّل يجب أن تختلف عن كلمتي المدير والمشاهد"}), 400
        if password and not (os.environ.get("NABD_DASH_PASSWORD") or os.environ.get("NABD_DASH_PASSWORD_HASH")):
            if stored_viewer and passwords.verify_password(password, stored_viewer):
                return jsonify({"ok": False, "error": "كلمة مرور المشاهد يجب أن تختلف عن كلمة مرور المدير"}), 400
            if stored_operator and passwords.verify_password(password, stored_operator):
                return jsonify({"ok": False, "error": "كلمة مرور المشغّل يجب أن تختلف عن كلمتي المدير والمشاهد"}), 400
        if password and not (os.environ.get("NABD_DASH_PASSWORD") or os.environ.get("NABD_DASH_PASSWORD_HASH")):
            cfg["dashboard"]["password"] = passwords.hash_password(password)
        if dash_in.get("clear_password"):
            cfg["dashboard"]["password"] = ""
        if viewer:
            cfg["dashboard"]["viewer_password"] = passwords.hash_password(viewer)
        if dash_in.get("clear_viewer_password") or dash_in.get("clear_password"):
            cfg["dashboard"]["viewer_password"] = ""
        if operator:
            cfg["dashboard"]["operator_password"] = passwords.hash_password(operator)
        if dash_in.get("clear_operator_password") or dash_in.get("clear_password"):
            cfg["dashboard"]["operator_password"] = ""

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
        if "workers" in snmp_in:
            sn["workers"] = min(64, _as_int(snmp_in.get("workers", 8), 8, 1))
        if "device_deadline_seconds" in snmp_in:
            sn["device_deadline_seconds"] = _as_range(
                snmp_in.get("device_deadline_seconds", 60), 60, 0, 3600)
        if "failure_backoff_seconds" in snmp_in:
            sn["failure_backoff_seconds"] = _as_range(
                snmp_in.get("failure_backoff_seconds", 60), 60, 0, 3600)
        if "failure_backoff_max_seconds" in snmp_in:
            sn["failure_backoff_max_seconds"] = _as_range(
                snmp_in.get("failure_backoff_max_seconds", 900), 900, 0, 86400)
        if "cpu_warn" in snmp_in:
            sn["cpu_warn"] = min(100, _as_int(snmp_in.get("cpu_warn", sn["cpu_warn"]), sn["cpu_warn"], 1))
        if "mem_warn" in snmp_in:
            sn["mem_warn"] = min(100, _as_int(snmp_in.get("mem_warn", sn["mem_warn"]), sn["mem_warn"], 1))
        if "rtt_warn" in snmp_in:
            sn["rtt_warn"] = _as_range(snmp_in.get("rtt_warn", sn["rtt_warn"]),
                                       sn["rtt_warn"], 1, 600000)
        if "sfp_rx_min" in snmp_in:
            sn["sfp_rx_min"] = _as_range(snmp_in.get("sfp_rx_min", sn["sfp_rx_min"]), sn["sfp_rx_min"], -60, 10)
        tpl_in = snmp_in.get("threshold_templates")
        if isinstance(tpl_in, dict):
            cur_tpl = sn.get("threshold_templates") or {}
            if not isinstance(cur_tpl, dict):
                cur_tpl = {}
            allowed = ("server", "switch", "router", "ap")
            for kind in allowed:
                row = tpl_in.get(kind)
                if not isinstance(row, dict):
                    continue
                base = cur_tpl.get(kind) or {}
                if not isinstance(base, dict):
                    base = {}
                merged = {
                    "cpu_warn": min(100, _as_int(row.get("cpu_warn", base.get("cpu_warn", 85)), base.get("cpu_warn", 85), 1)) if "cpu_warn" in row else base.get("cpu_warn"),
                    "mem_warn": min(100, _as_int(row.get("mem_warn", base.get("mem_warn", 85)), base.get("mem_warn", 85), 1)) if "mem_warn" in row else base.get("mem_warn"),
                    "rtt_warn": _as_range(row.get("rtt_warn", base.get("rtt_warn", 200.0)), base.get("rtt_warn", 200.0), 1, 600000) if "rtt_warn" in row else base.get("rtt_warn"),
                    "sfp_rx_min": _as_range(row.get("sfp_rx_min", base.get("sfp_rx_min", -20.0)), base.get("sfp_rx_min", -20.0), -60, 10) if "sfp_rx_min" in row else base.get("sfp_rx_min"),
                }
                cur_tpl[kind] = merged
            sn["threshold_templates"] = cur_tpl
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
                raw_kinds = re.split(r"[,?\s]+", raw_kinds)
            wh["kinds"] = [k for k in NOTIF_KEYS if k in {str(x).strip() for x in raw_kinds}]
        if wh["enabled"] and not wh["url"]:
            return jsonify({"ok": False, "error": "رابط Webhook غير صالح"}), 400

        if "notification_actions" in data:
            na = data.get("notification_actions")
            if na is None:
                na = []
            if not isinstance(na, list):
                return jsonify({"ok": False, "error": "notification_actions يجب أن تكون قائمة"}), 400
            cfg["notification_actions"] = na[:30]

        if "reports" in data:
            rp = data.get("reports") or {}
            if not isinstance(rp, dict):
                return jsonify({"ok": False, "error": "reports يجب أن يكون كائناً"}), 400
            rep = cfg.get("reports") or {}
            cfg["reports"] = rep
            if "org_name" in rp:
                rep["org_name"] = str(rp.get("org_name") or "").strip()[:120]
            if "logo_url" in rp:
                rep["logo_url"] = str(rp.get("logo_url") or "").strip()[:500]
            if "schedule_enabled" in rp:
                rep["schedule_enabled"] = bool(rp.get("schedule_enabled"))
            if "schedule_frequency" in rp:
                freq = str(rp.get("schedule_frequency") or "daily").strip().lower()
                rep["schedule_frequency"] = freq if freq in ("daily","weekly") else "daily"
            if "schedule_day_of_week" in rp:
                rep["schedule_day_of_week"] = _as_int(rp.get("schedule_day_of_week", 0), 0, 0) % 7
            if "schedule_hour" in rp:
                rep["schedule_hour"] = min(23, max(0, _as_int(rp.get("schedule_hour", 8), 8, 0)))
            if "schedule_minute" in rp:
                rep["schedule_minute"] = min(59, max(0, _as_int(rp.get("schedule_minute", 0), 0, 0)))
            if "schedule_range" in rp:
                rng = str(rp.get("schedule_range") or "24h").strip().lower()
                rep["schedule_range"] = rng if rng in ("24h","7d","30d") else "24h"
            if "schedule_channels" in rp:
                ch = rp.get("schedule_channels") or []
                if isinstance(ch, str):
                    ch = re.split(r"[,;\s]+", ch)
                allowed = {"email","telegram","webhook","slack","teams","sms"}
                rep["schedule_channels"] = [str(x).strip().lower() for x in ch if str(x).strip().lower() in allowed][:10]
            if "schedule_format" in rp:
                fmt = str(rp.get("schedule_format") or "html").strip().lower()
                rep["schedule_format"] = fmt if fmt in ("html","csv") else "html"

        try:
            save_config_file(cfg)
        except RuntimeError as e:
            # رفض تحقق (مثل ربط خارجي بلا كلمة مرور) قبل الكتابة: خطأ إدخال لا عطل خادم.
            return jsonify({"ok": False, "error": str(e)}), 400
        except Exception as e:
            log(f"تعذر حفظ الإعدادات: {e}")
            return jsonify({"ok": False, "error": "تعذر حفظ الإعدادات"}), 500
        apply_runtime_config(cfg)
        restart = (get_dash_host() != old_host or get_dash_port() != old_port)
        password_changed = bool(get_dash_pw()) and (get_dash_pw(), get_viewer_pw(), get_operator_pw()) != old_pw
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
            "telegram_enabled": get_tg_on(),
            "message": message,
        })

    app.register_blueprint(bp)
    return bp
