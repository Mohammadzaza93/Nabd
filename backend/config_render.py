# -*- coding: utf-8 -*-
"""كتابة config.yaml مع تعليقات عربية وحفظ المفاتيح غير المعروفة.

انتقلت من nabd.py (تقسيم الملفات الكبيرة) دون تغيير سلوك.
"""
import json

import yaml

from backend.config import NOTIF_KEYS, _normalize_config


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
    "webhook": {"enabled", "url", "slack_url", "teams_url", "whatsapp_url", "secret", "kinds"},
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
        f"  whatsapp_url: {_yaml_str(cfg['webhook'].get('whatsapp_url') or '')}   # WhatsApp gateway / CallMeBot (اختياري) (اختياري)",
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

