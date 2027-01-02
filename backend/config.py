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

import yaml

from backend.infrastructure.config_file import (  # noqa: F401  (re-export)
    Paths,
    load_yaml_config,
    resolve_paths,
)

# جذر المشروع، ويُستخدم fallback لمسارات الإعدادات الافتراضية.
_PACKAGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BASE = os.environ.get("NABD_HOME") or _PACKAGE_ROOT

NOTIF_KEYS = ("device_down", "device_up", "internet", "new_device", "daily_report",
              "port_down", "high_cpu", "high_mem", "high_rtt", "sfp_low",
              "custom_sensor", "new_client")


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





def _present_config_paths(cfg, prefix=(), depth=0):
    """مسارات المفاتيح الموجودة أصلاً في الإدخال قبل إكمال الافتراضيات.

    يستخدمها render_config حتى لا يمسح قسماً ضبطه المستخدم صراحةً ولو
    بقيم افتراضية، دون أن يخترع أقساماً لم تكن في الملف.
    """
    paths = set()
    if not isinstance(cfg, dict) or depth > 4:
        return paths
    for key, value in cfg.items():
        if str(key).startswith("_"):
            continue
        path = prefix + (str(key),)
        paths.add(".".join(path))
        paths |= _present_config_paths(value, path, depth + 1)
    return paths


def _normalize_config(cfg):
    """يكمل المفاتيح الناقصة حتى تعمل الإعدادات القادمة من الواجهة بأمان."""
    present = None
    if isinstance(cfg, dict):
        existing = cfg.get("_present_paths")
        # إعادة تطبيع إعدادات مطبّعة أصلاً: احتفظ بمسارات الملف الأصلي،
        # لأن الإدخال الحالي صار يحمل كل الأقسام الافتراضية مجسّدة.
        present = (sorted(str(x) for x in existing) if isinstance(existing, (list, tuple, set))
                   else sorted(_present_config_paths(cfg)))
    cfg = copy.deepcopy(cfg) if isinstance(cfg, dict) else {}
    if present is not None:
        cfg["_present_paths"] = present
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
    dash["basic_auth_enabled"] = bool(dash.get("basic_auth_enabled", True))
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
    snmp["require_v3"] = bool(snmp.get("require_v3", False))
    snmp["allow_v2c_fallback"] = bool(snmp.get("allow_v2c_fallback", True))
    snmp["port"] = _as_int(snmp.get("port", 161), 161, 1)
    snmp["timeout"] = _as_range(snmp.get("timeout", 1.5), 1.5, 0.2, 15)
    snmp["retries"] = _as_int(snmp.get("retries", 1), 1, 0)
    snmp["poll_seconds"] = _as_int(snmp.get("poll_seconds", 60), 60, 10)
    snmp["workers"] = min(64, _as_int(snmp.get("workers", 8), 8, 1))
    # مهلة إجمالية لاستعلام الجهاز الواحد (0 = تعطيل) وتراجع للأجهزة الفاشلة.
    snmp["device_deadline_seconds"] = _as_range(
        snmp.get("device_deadline_seconds", 60), 60, 0, 3600)
    snmp["failure_backoff_seconds"] = _as_range(
        snmp.get("failure_backoff_seconds", 60), 60, 0, 3600)
    snmp["failure_backoff_max_seconds"] = _as_range(
        snmp.get("failure_backoff_max_seconds", 900), 900, 0, 86400)
    snmp["cpu_warn"] = _as_int(snmp.get("cpu_warn", 85), 85, 1)
    snmp["mem_warn"] = _as_int(snmp.get("mem_warn", 85), 85, 1)
    snmp["rtt_warn"] = _as_range(snmp.get("rtt_warn", 200.0), 200.0, 1, 600000)
    snmp["sfp_rx_min"] = _as_range(snmp.get("sfp_rx_min", -20.0), -20.0, -60, 10)
    tpl_defaults = {
        "server": {"cpu_warn": 85, "mem_warn": 85, "rtt_warn": 200.0, "sfp_rx_min": -20.0},
        "switch": {"cpu_warn": 80, "mem_warn": 80, "rtt_warn": 100.0, "sfp_rx_min": -20.0},
        "router": {"cpu_warn": 80, "mem_warn": 80, "rtt_warn": 100.0, "sfp_rx_min": -20.0},
        "ap":     {"cpu_warn": 75, "mem_warn": 75, "rtt_warn": 50.0,  "sfp_rx_min": -20.0},
    }
    raw_tpl = snmp.get("threshold_templates") or {}
    if not isinstance(raw_tpl, dict):
        raw_tpl = {}
    clean_tpl = {}
    for kind, defs in tpl_defaults.items():
        row = raw_tpl.get(kind) or {}
        if not isinstance(row, dict):
            row = {}
        clean_tpl[kind] = {
            "cpu_warn": min(100, _as_int(row.get("cpu_warn", defs["cpu_warn"]), defs["cpu_warn"], 1)),
            "mem_warn": min(100, _as_int(row.get("mem_warn", defs["mem_warn"]), defs["mem_warn"], 1)),
            "rtt_warn": _as_range(row.get("rtt_warn", defs["rtt_warn"]), defs["rtt_warn"], 1, 600000),
            "sfp_rx_min": _as_range(row.get("sfp_rx_min", defs["sfp_rx_min"]), defs["sfp_rx_min"], -60, 10),
        }
    snmp["threshold_templates"] = clean_tpl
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

    # إعادة التشغيل عن بُعد (معطّلة افتراضياً؛ تتطلب ضبطاً صريحاً)
    rb = cfg.get("remote_reboot") or {}
    cfg["remote_reboot"] = rb
    rb["enabled"] = bool(rb.get("enabled", False))
    methods = [str(m).strip().lower() for m in (rb.get("methods") or ["snmp", "ssh"])]
    rb["methods"] = [m for m in ("snmp", "ssh") if m in methods]
    rb["cooldown_seconds"] = _as_int(rb.get("cooldown_seconds", 120), 120, 0)
    rb_snmp = rb.get("snmp") or {}
    rb["snmp"] = rb_snmp
    rb_snmp["community"] = str(rb_snmp.get("community") or "").strip()
    rb_snmp["oid"] = str(rb_snmp.get("oid") or "").strip().strip(".")
    rb_snmp["value"] = _as_int(rb_snmp.get("value", 1), 1, 0)
    rb_snmp["port"] = _as_int(rb_snmp.get("port", 161), 161, 1)
    rb_snmp["timeout"] = _as_range(rb_snmp.get("timeout", 2.0), 2.0, 0.2, 15)
    rb_snmp["retries"] = _as_int(rb_snmp.get("retries", 1), 1, 0)
    rb_snmp["kind_oids"] = {
        str(k).strip().lower(): str(v).strip().strip(".")
        for k, v in (rb_snmp.get("kind_oids") or {}).items() if str(v).strip()
    }
    rb_ssh = rb.get("ssh") or {}
    rb["ssh"] = rb_ssh
    rb_ssh["port"] = _as_int(rb_ssh.get("port", 22), 22, 1)
    rb_ssh["user"] = str(rb_ssh.get("user") or "").strip()
    rb_ssh["password"] = str(rb_ssh.get("password") or "")
    rb_ssh["command"] = str(rb_ssh.get("command") or "reboot").strip() or "reboot"
    rb_ssh["timeout"] = _as_range(rb_ssh.get("timeout", 6.0), 6.0, 1, 60)
    rb_ssh["strict_host_key"] = bool(rb_ssh.get("strict_host_key", False))

    sec = cfg.get("security") or {}
    cfg["security"] = sec
    sec["enabled"] = bool(sec.get("enabled", True))
    sec["sensitive_subnets"] = [str(x).strip() for x in (sec.get("sensitive_subnets") or []) if str(x).strip()]
    sec["ignore_macs"] = [str(x).strip().lower() for x in (sec.get("ignore_macs") or []) if str(x).strip()]
    sec["alert_new_mac"] = bool(sec.get("alert_new_mac", True))
    sec["alert_ip_conflict"] = bool(sec.get("alert_ip_conflict", True))
    sec["alert_mac_change"] = bool(sec.get("alert_mac_change", True))
    sec["cooldown_minutes"] = _as_int(sec.get("cooldown_minutes", 30), 30, 1)

    svc = cfg.get("service_monitor") or {}
    cfg["service_monitor"] = svc
    svc["enabled"] = bool(svc.get("enabled", True))
    svc["interval_seconds"] = _as_int(svc.get("interval_seconds", 60), 60, 15)
    ping_targets = svc.get("ping_targets") or [
        {"name": "Cloudflare DNS", "host": "1.1.1.1"},
        {"name": "Google DNS", "host": "8.8.8.8"},
    ]
    clean_ping = []
    for t in ping_targets:
        if isinstance(t, str):
            t = {"name": t, "host": t}
        name = str((t or {}).get("name") or (t or {}).get("host") or "").strip()
        host = str((t or {}).get("host") or "").strip()
        if name and host:
            clean_ping.append({"name": name[:80], "host": host[:120]})
    svc["ping_targets"] = clean_ping[:20]
    http_targets = svc.get("http_targets") or []
    clean_http = []
    for t in http_targets:
        if isinstance(t, str):
            t = {"name": t, "url": t}
        name = str((t or {}).get("name") or (t or {}).get("url") or "").strip()
        url = str((t or {}).get("url") or "").strip()
        if name and url:
            clean_http.append({"name": name[:80], "url": url[:500]})
    svc["http_targets"] = clean_http[:20]
    dns_targets = svc.get("dns_targets") or []
    clean_dns = []
    for t in dns_targets:
        if isinstance(t, str):
            t = {"name": t, "query": t}
        name = str((t or {}).get("name") or (t or {}).get("query") or "").strip()
        query = str((t or {}).get("query") or (t or {}).get("host") or "").strip()
        expect = str((t or {}).get("expect") or "").strip()
        if name and query:
            clean_dns.append({"name": name[:80], "query": query[:253], "expect": expect[:120]})
    svc["dns_targets"] = clean_dns[:20]
    rtsp_targets = svc.get("rtsp_targets") or []
    clean_rtsp = []
    for t in rtsp_targets:
        if isinstance(t, str):
            t = {"name": t, "url": t}
        name = str((t or {}).get("name") or (t or {}).get("url") or "").strip()
        url = str((t or {}).get("url") or "").strip()
        if name and url:
            clean_rtsp.append({"name": name[:80], "url": url[:500]})
    svc["rtsp_targets"] = clean_rtsp[:20]
    tcp_targets = svc.get("tcp_targets") or []
    clean_tcp = []
    for t in tcp_targets:
        if isinstance(t, str):
            # format host:port or name|host|port not supported; keep simple
            host, port = (t.rsplit(":", 1) + [""])[:2]
            t = {"name": t, "host": host, "port": port}
        name = str((t or {}).get("name") or "").strip()
        host = str((t or {}).get("host") or "").strip()
        port = _as_int((t or {}).get("port", 0), 0, 0)
        if (not name) and host and port:
            name = f"{host}:{port}"
        if name and host and port > 0:
            clean_tcp.append({"name": name[:80], "host": host[:253], "port": port})
    svc["tcp_targets"] = clean_tcp[:30]
    smtp_targets = svc.get("smtp_targets") or []
    clean_smtp = []
    for t in smtp_targets:
        if isinstance(t, str):
            host, port = (t.rsplit(":", 1) + ["25"])[:2]
            t = {"name": t, "host": host, "port": port}
        name = str((t or {}).get("name") or "").strip()
        host = str((t or {}).get("host") or "").strip()
        port = _as_int((t or {}).get("port", 25), 25, 1)
        if (not name) and host:
            name = f"SMTP {host}:{port}"
        if name and host:
            clean_smtp.append({
                "name": name[:80],
                "host": host[:253],
                "port": port,
                "starttls": bool((t or {}).get("starttls", False)),
                "tls": bool((t or {}).get("tls", False)),
            })
    svc["smtp_targets"] = clean_smtp[:20]
    svc["loss_warn_pct"] = _as_range(svc.get("loss_warn_pct", 20), 20, 1, 100)
    svc["jitter_warn_ms"] = _as_range(svc.get("jitter_warn_ms", 30), 30, 1, 10000)
    svc["http_timeout"] = _as_range(svc.get("http_timeout", 5), 5, 1, 30)
    svc["dns_timeout"] = _as_range(svc.get("dns_timeout", 3), 3, 1, 30)
    svc["rtsp_timeout"] = _as_range(svc.get("rtsp_timeout", 4), 4, 1, 30)
    svc["tcp_timeout"] = _as_range(svc.get("tcp_timeout", 3), 3, 1, 30)
    svc["smtp_timeout"] = _as_range(svc.get("smtp_timeout", 5), 5, 1, 30)

    web_keyword_targets = svc.get("web_keyword_targets") or []
    clean_wk = []
    for t in web_keyword_targets:
        if isinstance(t, str):
            t = {"name": t, "url": t}
        name = str((t or {}).get("name") or (t or {}).get("url") or "").strip()
        url = str((t or {}).get("url") or "").strip()
        keyword = str((t or {}).get("keyword") or (t or {}).get("contains") or "").strip()
        if name and url and keyword:
            clean_wk.append({"name": name[:80], "url": url[:500], "keyword": keyword[:120], "expect_absent": bool((t or {}).get("expect_absent", False))})
    svc["web_keyword_targets"] = clean_wk[:20]

    api_targets = svc.get("api_targets") or []
    clean_api = []
    for t in api_targets:
        if isinstance(t, str):
            t = {"name": t, "url": t}
        name = str((t or {}).get("name") or (t or {}).get("url") or "").strip()
        url = str((t or {}).get("url") or "").strip()
        method = str((t or {}).get("method") or "GET").strip().upper()[:10] or "GET"
        if method not in ("GET","HEAD","POST","PUT","PATCH","DELETE"):
            method = "GET"
        expect_status = _as_int((t or {}).get("expect_status", 200), 200, 100)
        keyword = str((t or {}).get("keyword") or (t or {}).get("contains") or "").strip()
        json_key = str((t or {}).get("json_key") or "").strip()
        if name and url:
            clean_api.append({
                "name": name[:80], "url": url[:500], "method": method,
                "expect_status": expect_status,
                "keyword": keyword[:120],
                "json_key": json_key[:120],
            })
    svc["api_targets"] = clean_api[:20]

    redis_targets = svc.get("redis_targets") or []
    clean_redis = []
    for t in redis_targets:
        if isinstance(t, str):
            host, port = (t.rsplit(":", 1) + ["6379"])[:2]
            t = {"name": t, "host": host, "port": port}
        name = str((t or {}).get("name") or "").strip()
        host = str((t or {}).get("host") or "").strip()
        port = _as_int((t or {}).get("port", 6379), 6379, 1)
        if (not name) and host:
            name = f"Redis {host}:{port}"
        if name and host:
            clean_redis.append({"name": name[:80], "host": host[:253], "port": port})
    svc["redis_targets"] = clean_redis[:20]

    pg_targets = svc.get("postgres_targets") or []
    clean_pg = []
    for t in pg_targets:
        if isinstance(t, str):
            host, port = (t.rsplit(":", 1) + ["5432"])[:2]
            t = {"name": t, "host": host, "port": port}
        name = str((t or {}).get("name") or "").strip()
        host = str((t or {}).get("host") or "").strip()
        port = _as_int((t or {}).get("port", 5432), 5432, 1)
        if (not name) and host:
            name = f"PostgreSQL {host}:{port}"
        if name and host:
            clean_pg.append({"name": name[:80], "host": host[:253], "port": port})
    svc["postgres_targets"] = clean_pg[:20]

    mysql_targets = svc.get("mysql_targets") or []
    clean_my = []
    for t in mysql_targets:
        if isinstance(t, str):
            host, port = (t.rsplit(":", 1) + ["3306"])[:2]
            t = {"name": t, "host": host, "port": port}
        name = str((t or {}).get("name") or "").strip()
        host = str((t or {}).get("host") or "").strip()
        port = _as_int((t or {}).get("port", 3306), 3306, 1)
        if (not name) and host:
            name = f"MySQL {host}:{port}"
        if name and host:
            clean_my.append({"name": name[:80], "host": host[:253], "port": port})
    svc["mysql_targets"] = clean_my[:20]

    cb = cfg.get("config_backup") or {}
    cfg["config_backup"] = cb
    cb["enabled"] = bool(cb.get("enabled", False))
    cb["interval_hours"] = _as_int(cb.get("interval_hours", 24), 24, 1)
    cb["keep"] = _as_int(cb.get("keep", 30), 30, 1)
    cb["dir"] = str(cb.get("dir") or "backups/configs").strip() or "backups/configs"
    ssh = cb.get("ssh") or {}
    cb["ssh"] = ssh
    ssh["user"] = str(ssh.get("user") or "").strip()
    ssh["password"] = str(ssh.get("password") or "")
    ssh["port"] = _as_int(ssh.get("port", 22), 22, 1)
    ssh["timeout"] = _as_int(ssh.get("timeout", 15), 15, 3)
    ssh["strict_host_key"] = bool(ssh.get("strict_host_key", True))
    ssh["known_hosts"] = str(ssh.get("known_hosts") or "").strip()[:500]
    ssh["allow_insecure_host_key"] = bool(ssh.get("allow_insecure_host_key", False))
    cmds = cb.get("commands") or {}
    cb["commands"] = {
        "mikrotik": str(cmds.get("mikrotik") or "/export show-sensitive"),
        "routeros": str(cmds.get("routeros") or "/export show-sensitive"),
        "cisco": str(cmds.get("cisco") or "show running-config"),
        "ubiquiti": str(cmds.get("ubiquiti") or "cat /tmp/system.cfg"),
        "default": str(cmds.get("default") or ""),
    }

    em = cfg.get("expiry_monitor") or {}
    cfg["expiry_monitor"] = em
    em["enabled"] = bool(em.get("enabled", False))
    em["interval_hours"] = _as_int(em.get("interval_hours", 12), 12, 1)
    em["warn_days"] = [int(x) for x in (em.get("warn_days") or [30, 7]) if str(x).strip().isdigit()][:5] or [30, 7]
    targets = em.get("targets") or []
    clean = []
    for t in targets:
        if isinstance(t, str):
            t = {"name": t, "url": t}
        name = str((t or {}).get("name") or (t or {}).get("url") or (t or {}).get("domain") or "").strip()
        url = str((t or {}).get("url") or "").strip()
        domain = str((t or {}).get("domain") or "").strip()
        if name and (url or domain):
            clean.append({"name": name[:120], "url": url[:500], "domain": domain[:253]})
    em["targets"] = clean[:50]
    em["timeout"] = _as_int(em.get("timeout", 10), 10, 2)

    vm = cfg.get("virtualization_monitor") or {}
    cfg["virtualization_monitor"] = vm
    vm["enabled"] = bool(vm.get("enabled", False))
    vm["interval_seconds"] = _as_int(vm.get("interval_seconds", 120), 120, 30)
    vm["timeout"] = _as_int(vm.get("timeout", 8), 8, 2)
    vm_targets = vm.get("targets") or []
    clean_vm = []
    for t in vm_targets:
        if isinstance(t, str):
            t = {"name": t, "provider": "custom", "url": t}
        provider = str((t or {}).get("provider") or "custom").strip().lower()[:30] or "custom"
        if provider not in ("vmware", "proxmox", "hyperv", "aws", "azure", "custom"):
            provider = "custom"
        name = str((t or {}).get("name") or provider).strip()[:120]
        url = str((t or {}).get("url") or "").strip()[:500]
        token = str((t or {}).get("token") or "")
        expect_status = _as_int((t or {}).get("expect_status", 200), 200, 100)
        json_key = str((t or {}).get("json_key") or "").strip()[:120]
        if name and (url or provider == "hyperv"):
            clean_vm.append({
                "name": name,
                "provider": provider,
                "url": url,
                "token": token,
                "expect_status": expect_status,
                "json_key": json_key,
            })
    vm["targets"] = clean_vm[:30]

    sshm = cfg.get("ssh_monitor") or {}
    cfg["ssh_monitor"] = sshm
    sshm["enabled"] = bool(sshm.get("enabled", False))
    sshm["interval_seconds"] = _as_int(sshm.get("interval_seconds", 60), 60, 15)
    sshm["timeout"] = _as_int(sshm.get("timeout", 10), 10, 3)
    sshm["max_hosts_per_cycle"] = _as_int(sshm.get("max_hosts_per_cycle", 20), 20, 1)
    # safety: disabled by default; requires strict host key policy by default
    sshm["strict_host_key"] = bool(sshm.get("strict_host_key", True))
    sshm["known_hosts"] = str(sshm.get("known_hosts") or "").strip()[:500]
    sshm["allow_insecure_host_key"] = bool(sshm.get("allow_insecure_host_key", False))
    targets = sshm.get("targets") or []
    clean = []
    for t in targets:
        if isinstance(t, str):
            t = {"name": t, "host": t}
        name = str((t or {}).get("name") or (t or {}).get("host") or "").strip()
        host = str((t or {}).get("host") or (t or {}).get("ip") or "").strip()
        user = str((t or {}).get("user") or "").strip()
        password = str((t or {}).get("password") or "")
        port = _as_int((t or {}).get("port", 22), 22, 1)
        services = (t or {}).get("services") or (t or {}).get("watched_services") or []
        if isinstance(services, str):
            services = [x.strip() for x in services.split(',') if x.strip()]
        clean_services = []
        for sv in (services if isinstance(services, list) else [])[:20]:
            sname = str(sv or "").strip()
            if re.fullmatch(r"[A-Za-z0-9_.@:+\-]+", sname):
                clean_services.append(sname[:120])
        if name and host and user:
            clean.append({
                "name": name[:120],
                "host": host[:253],
                "port": port,
                "user": user[:128],
                "password": password,
                "services": clean_services,
                "agent": str((t or {}).get("agent") or "ssh-monitor")[:80] or "ssh-monitor",
            })
    sshm["targets"] = clean[:50]

    pm = cfg.get("passive_monitoring") or {}
    cfg["passive_monitoring"] = pm
    pm["enabled"] = bool(pm.get("enabled", False))
    syslog = pm.get("syslog") or {}
    pm["syslog"] = syslog
    syslog["enabled"] = bool(syslog.get("enabled", True))
    syslog["host"] = str(syslog.get("host") or "0.0.0.0").strip() or "0.0.0.0"
    syslog["port"] = _as_int(syslog.get("port", 5140), 5140, 1)
    traps = pm.get("traps") or {}
    pm["traps"] = traps
    traps["enabled"] = bool(traps.get("enabled", True))
    traps["host"] = str(traps.get("host") or "0.0.0.0").strip() or "0.0.0.0"
    traps["port"] = _as_int(traps.get("port", 1620), 1620, 1)
    pm["alert_keywords"] = [str(x).strip().lower() for x in (pm.get("alert_keywords") or ["link down", "link up", "login failed", "failure", "critical", "error"]) if str(x).strip()][:30]

    rep = cfg.get("reports") or {}
    cfg["reports"] = rep
    rep["org_name"] = str(rep.get("org_name") or "").strip()[:120]
    rep["logo_url"] = str(rep.get("logo_url") or "").strip()[:500]
    rep["schedule_enabled"] = bool(rep.get("schedule_enabled", False))
    freq = str(rep.get("schedule_frequency") or "daily").strip().lower()
    rep["schedule_frequency"] = freq if freq in ("daily", "weekly") else "daily"
    rep["schedule_day_of_week"] = _as_int(rep.get("schedule_day_of_week", 0), 0, 0) % 7
    rep["schedule_hour"] = _as_int(rep.get("schedule_hour", 8), 8, 0)
    rep["schedule_hour"] = min(23, max(0, rep["schedule_hour"]))
    rep["schedule_minute"] = _as_int(rep.get("schedule_minute", 0), 0, 0)
    rep["schedule_minute"] = min(59, max(0, rep["schedule_minute"]))
    rng = str(rep.get("schedule_range") or "24h").strip().lower()
    rep["schedule_range"] = rng if rng in ("24h", "7d", "30d") else "24h"
    ch = rep.get("schedule_channels") or ["email", "telegram"]
    if isinstance(ch, str):
        ch = re.split(r"[,;\s]+", ch)
    allowed = {"email", "telegram", "webhook", "slack", "teams", "sms"}
    rep["schedule_channels"] = [str(x).strip().lower() for x in ch if str(x).strip().lower() in allowed][:10] or ["email", "telegram"]
    rep["schedule_format"] = "html" if str(rep.get("schedule_format") or "html").strip().lower() not in ("html","csv") else str(rep.get("schedule_format") or "html").strip().lower()

    agents = cfg.get("agents") or {}
    cfg["agents"] = agents
    agents["enabled"] = bool(agents.get("enabled", False))
    tokens = agents.get("tokens") or []
    if isinstance(tokens, str):
        tokens = [tokens]
    if not isinstance(tokens, list):
        tokens = []
    clean_tokens = []
    for t in tokens[:100]:
        if isinstance(t, dict):
            tok = str(t.get('token') or '').strip()
            name = str(t.get('name') or t.get('agent') or '').strip()
            if not tok:
                continue
            row = {'token': tok}
            if name:
                row['name'] = name[:80]
            clean_tokens.append(row)
        else:
            tok = str(t or '').strip()
            if tok:
                clean_tokens.append(tok)
    agents["tokens"] = clean_tokens
    agents["allow_legacy_tokens"] = bool(agents.get("allow_legacy_tokens", False))

    ad = cfg.get("anomaly_detection") or {}
    cfg["anomaly_detection"] = ad
    ad["enabled"] = bool(ad.get("enabled", False))
    ad["lookback_days"] = _as_int(ad.get("lookback_days", 14), 14, 3)
    ad["min_samples"] = _as_int(ad.get("min_samples", 10), 10, 3)
    ad["rtt_multiplier"] = _as_range(ad.get("rtt_multiplier", 2.0), 2.0, 1.2, 10.0)
    ad["rtt_min_ms"] = _as_range(ad.get("rtt_min_ms", 20), 20, 5, 5000)
    ad["cpu_delta"] = _as_range(ad.get("cpu_delta", 25), 25, 5, 100)
    ad["sfp_drop_dbm"] = _as_range(ad.get("sfp_drop_dbm", 3.0), 3.0, 0.5, 20.0)

    ar = cfg.get("auto_remediation") or {}
    cfg["auto_remediation"] = ar
    ar["enabled"] = bool(ar.get("enabled", False))
    ar["dry_run"] = bool(ar.get("dry_run", False))
    ar["strict_host_key"] = bool(ar.get("strict_host_key", True))
    ar["allow_insecure_host_key"] = bool(ar.get("allow_insecure_host_key", False))
    ar["allow_unverified_poe_port"] = bool(ar.get("allow_unverified_poe_port", False))
    ar["live_poe_inventory"] = bool(ar.get("live_poe_inventory", False))
    ar["lock_ttl_seconds"] = _as_int(ar.get("lock_ttl_seconds", 600), 600, 30)
    ar["known_hosts"] = str(ar.get("known_hosts") or "").strip()[:500]
    allowed_actions = ar.get("allowed_actions") or ["webhook", "reboot", "poe_cycle"]
    if isinstance(allowed_actions, list):
        ar["allowed_actions"] = [str(x).strip().lower()[:30] for x in allowed_actions if str(x).strip()][:20]
    else:
        ar["allowed_actions"] = ["webhook", "reboot", "poe_cycle"]
    ssh = ar.get("ssh") or {}
    if not isinstance(ssh, dict):
        ssh = {}
    ar["ssh"] = {
        "user": str(ssh.get("user") or "").strip()[:128],
        "password": str(ssh.get("password") or ""),
        "port": _as_int(ssh.get("port", 22), 22, 1),
        "timeout": _as_int(ssh.get("timeout", 15), 15, 3),
        "strict_host_key": bool(ssh.get("strict_host_key", ar["strict_host_key"])),
        "known_hosts": str(ssh.get("known_hosts") or ar["known_hosts"] or "").strip()[:500],
        "allow_insecure_host_key": bool(ssh.get("allow_insecure_host_key", ar["allow_insecure_host_key"])),
    }
    rules = ar.get("rules") or []
    clean_rules = []
    for r in rules[:50]:
        if not isinstance(r, dict):
            continue
        clean_rules.append({
            "name": str(r.get("name") or "rule").strip()[:80],
            "enabled": bool(r.get("enabled", True)),
            "dry_run": bool(r.get("dry_run", False)),
            "when_type": str(r.get("when_type") or "device_down").strip()[:40],
            "name_contains": str(r.get("name_contains") or "").strip().lower()[:80],
            "kind": str(r.get("kind") or "").strip().lower()[:40],
            "action": str(r.get("action") or "webhook").strip().lower()[:30],
            "url": str(r.get("url") or "").strip()[:500],
            "cooldown_minutes": _as_int(r.get("cooldown_minutes", 60), 60, 1),
            "max_per_hour": _as_int(r.get("max_per_hour", 1), 1, 1),
        })
    ar["rules"] = clean_rules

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
    hook["whatsapp_url"] = str(hook.get("whatsapp_url") or "").strip()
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

    sms = cfg.get("sms") or {}
    cfg["sms"] = sms
    sms["enabled"] = bool(sms.get("enabled", False))
    sms["provider"] = str(sms.get("provider") or "webhook").strip().lower()[:30] or "webhook"
    sms["url"] = str(sms.get("url") or "").strip()[:500]
    sms["token"] = str(sms.get("token") or "")
    sms["from"] = str(sms.get("from") or sms.get("sender") or "").strip()[:80]
    to = sms.get("to") or []
    if isinstance(to, str):
        to = re.split(r"[,;\s]+", to)
    sms["to"] = [str(x).strip()[:40] for x in to if str(x).strip()][:20]
    sms["timeout"] = _as_int(sms.get("timeout", 10), 10, 2)

    actions = cfg.get("notification_actions") or []
    clean_actions = []
    for a in (actions if isinstance(actions, list) else [])[:30]:
        if not isinstance(a, dict):
            continue
        kinds = a.get("kinds") or []
        if isinstance(kinds, str):
            kinds = re.split(r"[,?\s]+", kinds)
        kinds = [str(x).strip() for x in kinds if str(x).strip()][:40]
        steps = a.get("steps") or []
        clean_steps = []
        for stp in (steps if isinstance(steps, list) else [])[:10]:
            if not isinstance(stp, dict):
                continue
            media = stp.get("media") or []
            if isinstance(media, str):
                media = re.split(r"[,?\s]+", media)
            allowed_media = {"telegram","email","webhook","slack","teams","sms"}
            media = [str(x).strip().lower() for x in media if str(x).strip().lower() in allowed_media][:10]
            if not media:
                media = ["telegram"]
            clean_steps.append({
                "delay_minutes": _as_int(stp.get("delay_minutes", 0), 0, 0),
                "media": media,
                "message_prefix": str(stp.get("message_prefix") or "").strip()[:120],
            })
        if not clean_steps:
            clean_steps = [{"delay_minutes": 0, "media": ["telegram"], "message_prefix": ""}]
        clean_actions.append({
            "name": str(a.get("name") or "Action").strip()[:80] or "Action",
            "enabled": bool(a.get("enabled", True)),
            "kinds": kinds,
            "steps": clean_steps,
        })
    cfg["notification_actions"] = clean_actions

    cep = cfg.get("cep") or {}
    cfg["cep"] = cep
    cep["enabled"] = bool(cep.get("enabled", True))
    cep["dedup_window_seconds"] = _as_int(cep.get("dedup_window_seconds", 300), 300, 10)
    cep["correlation_window_seconds"] = _as_int(cep.get("correlation_window_seconds", 300), 300, 30)
    cep["suppress_flapping_seconds"] = _as_int(cep.get("suppress_flapping_seconds", 600), 600, 30)

    cfg["check_interval"] = _as_int(cfg.get("check_interval", 10), 10, 2)
    cfg["fail_threshold"] = _as_int(cfg.get("fail_threshold", 3), 3, 1)
    cfg["workers"] = _as_int(cfg.get("workers", 100), 100, 1)
    cfg["check_timeout_seconds"] = _as_range(
        cfg.get("check_timeout_seconds", 3), 3, 0.5, 30)
    cfg["events_retention_days"] = _as_int(cfg.get("events_retention_days", 30), 30, 1)
    cfg["heartbeat_hour"] = _norm_hour(cfg.get("heartbeat_hour", 8))
    cfg["language"] = ("en" if str(cfg.get("language") or "ar").strip().lower()
                       in ("en", "eng", "english", "en-gb", "en-us") else "ar")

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


