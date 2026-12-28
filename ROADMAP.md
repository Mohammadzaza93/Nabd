# خارطة تطوير نبض (Roadmap)

> الهدف: تحويل نبض من مشروع مراقبة شبكات متماسك إلى منصة أكثر أماناً، أسهل صيانة وأوسع دعماً لبيئات الشبكات الحديثة — بتطوير تدريجي مضبوط دون إعادة كتابة.

## المراحل

| المرحلة | المدة | المخرجات |
|---------|-------|-----------|
| 1. الأمان والجودة | 4 أسابيع | PostgreSQL SSL، تحذيرات SNMP، fuzz tests، Ruff، coverage، SECURITY.md |
| 2. تفكيك البنية | 6 أسابيع | Blueprints، services، فصل الإشعارات، entrypoint خفيف |
| 3. مصادر البيانات | 8 أسابيع | RouterOS API، UniFi Controller API، تمهيد SNMPv3 |
| 4. الواجهة والمجتمع | 6 أسابيع | تشخيص بدرجة ثقة، شاشة صحة النظام، README إنجليزي، قوالب Issues |

## المرحلة 1: الأمان والجودة (المنفذة الآن)

- [x] افتراض `sslmode=prefer` في PostgreSQL بدل `disable`، مع تحذير عند اتصال خارجي بلا تشفير
- [x] تحذير عند استخدام SNMP community = `public`
- [x] Fuzz tests لمحلل BER/SNMP (`tests/test_snmp_fuzz.py`)
- [x] Ruff في CI (قواعد الأخطاء الحرجة أولاً)
- [x] Coverage في CI بدون حد صارم في البداية
- [x] SECURITY.md

## المرحلة 2: تفكيك البنية (قيد التنفيذ)

النهج: نقل مجموعات المسارات تدريجياً إلى `backend/api/` كـ Blueprints مع حقن
التبعيات صراحةً، دون إعادة كتابة شاملة وبقاء السلوك والرسائل كما هي.

- [x] `backend/api/security.py` — سجل التدقيق ورموز API (PR #7)
- [x] `backend/api/maintenance.py` — نوافذ الصيانة وتفعيلها لجهاز (PR #9)
- [x] `backend/api/infra.py` — `/api/infra` للقراءة فقط (PR #10)
- [x] `backend/api/alerts.py` — التنبيهات وSSE (PR #11)
- [x] `backend/api/database.py` — `/api/db/*` والنسخ الاحتياطي
- [x] `backend/api/observability.py` — مسارات المراقبة والصحة والتقارير + `web/pages.py` (PR #15)
- [x] `backend/api/auth.py` — الدخول والخروج والتحقق بخطوتين (PR #16)
- [x] `backend/api/events.py` — سجل الأحداث والحوادث (PR #17)
- [x] `backend/api/clients.py` — المتصلون اللاسلكيون (PR #18)
- [x] `backend/api/notify.py` — اختبار الإشعارات تيليجرام/Webhook/البريد (PR #19)
- [x] `backend/api/scan.py` — الفحص والاكتشاف التلقائي (PR #20)
- [x] `backend/api/snmp_routes.py` — فحص المنافذ واستعلام SNMP (PR #21)
- [x] `backend/api/settings.py` — الإعدادات `/api/settings` (PR #22) — آخر مسار:
  ٠ `@app.route` متبقٍ في `nabd.py`
- [x] `backend/domain/` — منطق نقي: تنقية الحساس، عرض الجهاز، الطوبولوجيا (PR #23)
- [x] `backend/infrastructure/` — محوّل ملفات الإعدادات (مسارات/YAML/كتابة ذرّية) (PR #24)
- [x] توصيل حالات الاستخدام الأربع بمسارات `/api/insights/*` للقراءة فقط (PR #25)
- [x] نقطة دخول خفيفة: إزالة الآثار الجانبية وقت الاستيراد وتأجيلها إلى
  `bootstrap()` (PR #26) — `import nabd` لا يقرأ إعدادات ولا يفتح قاعدة بيانات
  ولا ينشئ التطبيق، مع اختبار انحدار.
- [x] `backend/services/notifications.py` — خدمة الإشعارات (تيليجرام/بريد/
  Webhook/Slack/Teams/تصعيد) بحقن صريح (PR #27)
- [x] `backend/services/alerts.py` — حساب التنبيهات النشطة بلقطة أجهزة/SNMP
  محقونة (PR #28)
- [x] `backend/services/diagnosis.py` — تشخيص الانقطاعات والاستعلام بعد التعافي
- [x] `backend/services/device_store.py` — مخزن الأجهزة وCRUD و`devices.csv`
- [ ] مراجعة الخدمات المتبقية وتخفيف الاعتماد على globals في `nabd.py`

## المرحلة 3: مصادر البيانات (قيد التنفيذ)

- [x] RouterOS API لجلب العملاء اللاسلكيين (حزمة `librouteros` المجانية) — PR #6
- [x] SNMPv3 اختياري عبر `pysnmp` (رخصة BSD) — PR #8
- [x] UniFi Controller API — موصل قراءة آمن مع API Key/تسجيل دخول، تطبيع العملاء،
  ومزامنة اختيارية إلى `wifi_clients` عبر مطابقة نقطة الوصول بالاسم أو MAC

## الأولويات القادمة

1. فصل `nabd.py` إلى Blueprints وخدمات (انظر الهيكل المقترح أدناه)
2. دعم RouterOS API و UniFi Controller API لجلب العملاء اللاسلكيين
3. تمهيد SNMPv3 (يُفضّل مكتبة موثوقة بدل تنفيذ يدوي)
4. درجة ثقة للتشخيص + تأكيد المستخدم
5. شاشة أول تشغيل، README إنجليزي، CHANGELOG، CONTRIBUTING، قوالب Issues

## الهيكل المستهدف

```
nabd/
  app.py            # create_app + bootstrap
  config.py
  backend/
    api/            # devices, alerts, settings, reports, auth, health
    services/       # device_service, alert_service, diagnosis_service, notification_service
    notify/         # telegram, email, webhook, escalation
  collector/
    probes/         # ping, snmp, routeros, unifi
  storage/          # db, migrations, repositories
  web/              # pwa, static, templates
tests/
```

## المبادئ

1. لا إعادة كتابة شاملة — تطوير تدريجي.
2. الأمان قبل الميزات الكبيرة.
3. كل تغيير كبير معه اختبار.
4. سهولة التشغيل الافتراضية تبقى بسيطة.
5. الحفاظ على الواجهة والتوثيق العربي.

## الإصدارات

- **2.7** — Security & Quality: تحذيرات، SSL، fuzz، lint، coverage، SECURITY.md
- **2.8** — Architecture Cleanup: create_app، Blueprints، services، notify
- **2.9** — Network Integrations: RouterOS API، UniFi API، مصادر بيانات متعددة
- **3.0** — Secure Monitoring Platform: SNMPv3 (أو تمهيد رسمي)، شاشة أول تشغيل، درجة ثقة التشخيص، توثيق كامل
