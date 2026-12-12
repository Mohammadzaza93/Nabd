# سجل التغييرات (CHANGELOG)

كل التغييرات المهمة في نبض تُوثق هنا. التنسيق مستوحى من Keep a Changelog.

## [2.8] — غير منشور

### تفكيك البنية
- فصل مسارات الدخول والخروج والتحقق بخطوتين (`/api/login`, `/api/logout`,
  `/api/mfa/*`) إلى `backend/api/auth.py`.
- فصل مسارات سجل الأحداث والحوادث (`/api/events*`, `/api/incidents*`) إلى
  `backend/api/events.py` مع مرشّحات السجل وتسميات الأحداث.
- فصل مسارات المتصلين (`/api/clients*`) إلى `backend/api/clients.py`.
- فصل اختبارات الإشعارات (`/api/telegram/*`, `/api/webhook/test`,
  `/api/email/test`) إلى `backend/api/notify.py`.
- فصل الفحص والاكتشاف (`/api/scan/*`, `/api/discover`) إلى
  `backend/api/scan.py`.
- فصل فحص المنافذ واستعلام SNMP (`/api/device*`, `/api/snmp/*`) إلى
  `backend/api/snmp_routes.py`.
- فصل مسارات الإعدادات (`/api/settings`) إلى `backend/api/settings.py` —
  ومعها لم يبقَ أي `@app.route` في `nabd.py` (كل المسارات الآن Blueprints).
- إضافة طبقة `backend/domain/` النقية (تنقية الحساس، عرض الجهاز، الطوبولوجيا)
  ونقل هذا المنطق من `backend/application/use_cases.py` إليها، مع اختبار يمنع
  أي اعتماد على Flask/DB/الشبكة داخل الطبقة.
- إضافة طبقة `backend/infrastructure/` (محوّل ملفات الإعدادات: المسارات، قراءة
  YAML الآمنة، الكتابة الذرّية) واعتماد `backend.config` عليها مع إعادة تصدير
  الأسماء نفسها للتوافق، واختبار يمنع اعتماد `domain`/`application` عليها.
- توصيل حالات الاستخدام الأربع بمسارات قراءة فقط تحت `/api/insights/*`
  (حالة جهاز، الطوبولوجيا، التنبيهات النشطة، التشخيص) مع تنقية المخرجات.
- فصل مسارات المراقبة والصحة والتقارير (`/api/status`, `/metrics`, `/healthz`,
  `/api/reports`, `/`) إلى `backend/api/observability.py`.
- نقل الصفحات والأيقونات الثابتة (`PAGE`, `LOGIN_PAGE`, `FAVICON`) إلى
  `web/pages.py` — تراجع `nabd.py` بأكثر من 1200 سطر.
- فصل مسارات الأمان (سجل التدقيق ورموز API) إلى `backend/api/security.py`.
- فصل نوافذ الصيانة إلى `backend/api/maintenance.py`.
- فصل `/api/infra` للقراءة فقط إلى `backend/api/infra.py`.
- فصل التنبيهات والبث الحي SSE إلى `backend/api/alerts.py`.
- فصل `/api/db/*` والنسخ الاحتياطي إلى `backend/api/database.py`.
- كل الوحدات تستقبل تبعياتها صراحةً عبر `register(app, ...)` بدل المتغيرات العامة.
- استخراج منطق التشخيص بعد الانقطاع (`diagnose_down`/`poll_recovered`) إلى
  `backend/services/diagnosis.py`، ومنطق مخزن الأجهزة/CSV (القراءة/الكتابة/
  التطبيع/CRUD) إلى `backend/services/device_store.py` مع إبقاء واجهات
  `nabd.py` كأغلفة رفيعة لتقليص الملف.
- استخراج حلقة المراقبة/دورة الفحص (`send_group`/`cycle`/`monitor_loop`) إلى
  `backend/services/orchestrator.py` مع إبقاء أغلفة `nabd.py` مرتبطة بنفس
  التبعيات والسلوك.
- استخراج القياسات/التقارير (`record_samples`/`metrics_series`/`sla_report`/
  `smart_summary`/`smart_summary_text`) إلى `backend/services/reports.py` مع
  إبقاء أغلفة `nabd.py` والتصدير المتوافق لـ `SAMPLE_RANGES`/`SAMPLE_SOURCE`.
- استخراج كتلة SNMP/الاستطلاع (`poll_device`/`snmp_loop`/مساعدات SNMP وقراءة
  الواجهات/الواي فاي/الحساسات) إلى `backend/services/snmp.py` مع تهيئة تبعيات
  صريحة وإعادة تصدير الأسماء اللازمة من `nabd.py`.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 1): ربط globals الأساسية
  (sessions/auth/locks/queues/SNMP state) بكائن `RUNTIME` كمصدر وحيد مع اختبار
  هوية.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 2): توحيد مالكي `CFG`/`DEVS`/
  `ESCALATION_STATE` عبر `RUNTIME.bind_core_state()` مع accessors واختبارات هوية.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 3): توحيد حالة الإشعارات/الأقفال
  الأساسية (`NOTIF`/policies/templates/`LOCK`/`CSV_LOCK`/`LAST_CYCLE`) عبر
  `RUNTIME` مع الحفاظ على الهوية وتحديث اختبارات alias.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 4): توحيد الحاويات القابلة للتغيير
  المتبقية ذات الهوية المستقرة (`OUTQ`/`STATUS_COND`/`INCIDENT_LOCK`/`NET`/
  `MAINT_SCHED_DONE`/`MFA_PENDING`/`TOKEN_ROLES`/`LAST_ROS_WIFI`) عبر `RUNTIME`.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 5): بدء مسار الـ scalars المعاد
  ربطها عبر مرآة/Accessors في `RUNTIME` (`interval/thresh/workers/probe_timeout/
  tg_on/snmp_on/token/chats`) مع مزامنة عند init/apply_runtime_config واختبارات.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 6): توسيع مرآة scalars لتشمل
  (`dash_host/dash_port/basic_auth_enabled/events_keep_days/hb_hour/metrics_on/
  metrics_step/metrics_keep_days`) مع مزامنة واختبارات.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 7): تحويل مجموعة مستهلكين محدودة
  في wiring (`TG_ON/SNMP_ON/INTERVAL/THRESH/WORKERS/HB_HOUR/TOKEN/CHATS`) لقراءة
  القيم عبر `RUNTIME` getters/fields بدل globals مباشرة.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 8): توسيع scalar mirror لـ
  `LIVE_SECONDS` وإعدادات ping المتبقية و`METRICS_ROLLUP_*` مع مزامنة واختبارات.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 9): تحويل مستهلكي wiring محدودين
  (`BASIC_AUTH_ENABLED`/`LIVE_SECONDS`) للقراءة عبر `RUNTIME` getters.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 10): تحويل قراءتين مباشرتين داخل
  `nabd.py` (`EVENTS_KEEP_DAYS`/`METRICS_KEEP_DAYS` في cleanup) إلى `RUNTIME`
  getters مع fallback آمن.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 11): تحويل مستهلكين محدودين داخل
  `nabd.py` (metrics wrappers + wiring لـ events/dash/probe/chats) إلى `RUNTIME`
  getters/fields مع fallback آمن.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 12): تحويل مستهلكين محدودين داخل
  `nabd.py` لمسار المراقبة/التشخيص (`INTERVAL/THRESH/WORKERS/SNMP_ON`) إلى
  `RUNTIME` getters.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 13): تحويل قراءات `TG_ON/SNMP_ON`
  المتبقية في دوال CLI/تشغيل/طباعة داخل `nabd.py` إلى `RUNTIME` مع fallback.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 14): تحويل قراءات مباشرة متبقية
  داخل `nabd.py` لمسار CLI/config builder (`INTERVAL/THRESH/WORKERS/
  PROBE_TIMEOUT/METRICS_KEEP_DAYS/EVENTS_KEEP_DAYS/LIVE_SECONDS`) إلى `RUNTIME`
  مع fallback.
- تقليص ازدواج حالة التشغيل (دفعة AppRuntime 15): مرآة/Accessors آمنة (in-memory)
  لـ `DISC_ON/AUTH_*` وإعدادات لوحة حساسة + تحويل wiring محدود إلى `RUNTIME`
  بدون كشف أسرار.
- تنظيف داخلي (Micro-batch B): توحيد مزامنة scalars إلى helper واحد
  `_sync_runtime_scalars()` يُستدعى من init/apply_runtime_config فقط.
- تنظيف داخلي (Micro-batch C): تحويل قراءات مباشرة متبقية لـ
  `DISC_ON/AUTH_MAX_FAILS/AUTH_BLOCK_SECONDS` في loops/auth/snmp wiring إلى
  `RUNTIME` getters مع fallback.

### Dashboard UI/UX
- تحسين الصفحة الرئيسية: شريط بحث علوي فوري (اسم/IP) مع اختصار `Ctrl+K`
  ومزامنة مع بحث الأجهزة.
- إضافة فلاتر سريعة (الكل/متوقفة/بطيئة/كاميرات/راوترات) مع تمييز الحالة النشطة.
- تحسين بطاقات "يحتاج انتباهك الآن": معلومات تشخيصية (النوع/المجموعة/مدة
  التوقف/آخر استجابة) + إجراءات سريعة (نسخ IP/تفاصيل).
- جعل بطاقة "لا يوجد أجهزة إنترنت مضبوطة" مضغوطة مع نسبة صحة الشبكة وزر إعداد.
- تمييز IP كشارة قابلة للنسخ، وفصل بصري بين مؤشرات الحالة وأدوات التحكم.
- جولة تحسينات UI إضافية:
  - خريطة الشبكة: تخطيط شجري أفقي (يسار→يمين) بدل التكديس العمودي، مع إخفاء
    التسميات عند التصغير وإظهارها عند التكبير.
  - المتصلون بنقاط الوصول: عرض ملاحظة "عدم دعم SNMP" مرة واحدة أعلى القائمة
    بدل تكرارها في كل بطاقة + أيقونة (i) عند النقطة.
  - مركز التنبيهات: تجميع الإجراءات في عمود واحد، تحديد متعدد (Checkbox) مع
    إجراءات مجمّعة (تأكيد/صيانة للمحدد).
  - الانقطاعات: استبدال سؤال التقييم النصي بأيقونات مدمجة (👍/👎/❓).
  - السويتشات/نقاط الوصول: أشرطة تقدم مصغرة للمعالج والذاكرة.
  - تقارير SLA: تحسين التمرير الأفقي واختصار صيغة الوقت.
  - صحة النظام: عرض المسارات/الإصدارات باتجاه LTR.
  - تلميح SNMP في الهيدر يوضح أنه عدد الأجهزة المستجيبة في آخر دورة فحص.
- جولة تحسينات UI إضافية (تشغيل/تنبيه):
  - شريط تقدم رفيع للتحديث التلقائي (مع إيقاف مؤقت عند التفاعل/القراءة).
  - عدّاد أجهزة متأثرة بجانب "الانقطاعات" في الشريط الجانبي.
  - زر تنبيه صوتي اختياري (جرس) مع منع تكرار التنبيه لنفس سقوط الجهاز.
  - زر وضع شاشة المراقبة (NOC) لإخفاء الشريط الجانبي/الهيدر وتكبير العرض.
  - تحسينات سجل التدقيق: فلتر سريع (تغييرات إدارية/إخفاء تسجيل الدخول) وتمييز بصري للعمليات الحساسة.
- أدوات سريعة داخل بطاقة الجهاز:
  - **Traceroute بصري**: تشغيل `tracert`/`traceroute` على الخادم وإظهار القفزات مع تمييز أول قفزة منقطعة ونقطة الوصول.
  - **فحص منافذ تفصيلي**: حالة مفتوح/مغلق لكل منفذ حساس (22/80/443/8291/3389…) مع زمن الاستجابة، لا المفتوحة فقط.
  - **إعادة تشغيل عن بُعد**: عبر SNMP SET أو SSH (paramiko) بعد تأكيد كلمة مرور المدير، مع cooldown لكل جهاز و`remote_reboot` معطّل افتراضياً.
  - الأوامر تُبنى كقوائم معاملات بلا shell، والأهداف من الجرد فقط، وكل الإعدادات/الأسرار تبقى في الخادم.
- تطبيق الجوال (تثبيت مباشر بدون متاجر):
  - صفحة عامة `/app` لتحميل/تثبيت نسخة الجوال مع خطوات أندرويد (Chrome) وآيفون (Safari) ونسخ رابط الموقع.
  - زر «تطبيق» في الهيدر + نافذة تثبيت داخل اللوحة، ورابط تثبيت في صفحة الدخول.
  - بيان PWA محدّث (id/scope/اختصارات) وأيقونات PNG مولّدة داخلياً (192/512/maskable/apple) بلا اعتماديات خارجية.
  - عامل خدمة محسّن: تخزين الأصول مسبقاً، صفحة `/offline` عند انقطاع الاتصال، وتجاهل `/api/*`.
  - السماح بمسارات `pwa.*` دون تسجيل دخول (بيان/أيقونات/عامل خدمة/صفحة التثبيت) مع إبقاء اللوحة والـAPI محمية.
- إزالة كل الآثار الجانبية وقت الاستيراد من `nabd.py`: لم يعد `import nabd`
  يقرأ `config.yaml` ولا يفتح قاعدة البيانات ولا ينشئ تطبيق Flask ولا يشغّل
  خيوطاً. صار كل ذلك يتم عند الطلب عبر `bootstrap()` الذي يستدعيه `main()`
  و`init_db()`، مع طبقة توافق مؤجلة (`__getattr__`) تُبقي `nabd.app` وأسماء
  الحالة تعمل عند أول وصول، واختبار انحدار `tests/test_bootstrap.py`.
- استخراج أول خدمة مستقلة في `backend/services/notifications.py`: نقل منطق
  تيليجرام والبريد وWebhook وSlack/Teams وسياسة التصعيد وإعادة المحاولة من
  `nabd.py` إلى `NotificationService` بحقن صريح (طوابير، جلسات، وgetters
  للإعدادات المتغيّرة). السلوك والرسائل كما هي، مع اختبارات
  `tests/test_notifications_service.py`.
- استخراج حساب التنبيهات النشطة إلى `backend/services/alerts.py`
  (`AlertService`) بلقطة أجهزة وحالة SNMP ودالة قاعدة البيانات المحقونة،
  مع بقاء المخرجات وحالات الإقرار والصيانة كما هي واختبار
  `tests/test_alerts_service.py`.
- استمرارية حالة التتبع في `FailureTracker`: جدول `alert_state`
  (name/state/failures/changed_at/updated_at) في SQLite وPostgreSQL، تُقرأ
  عند أول استعمال وتُحفظ عند تغيّر الحالة/العداد (لا عند كل فحص) وتُحذف عند
  `forget()`. بعد إعادة التشغيل لا تعود الأجهزة إلى `unknown`، ويعطي أول نجاح
  لجهاز كان `down` قيمة `just_recovered=True`، ويشمل الجدول ترحيل SQLite إلى
  PostgreSQL (اختبار `tests/test_alert_state.py`). عند تعافي قاعدة البيانات
  بعد تعذّرها، لا تُستبدل الحالة الأحدث في الذاكرة بالقيمة القديمة من القاعدة،
  وتُعرَض أخطاء الحفظ في حالة المجمّع/`/api/status`.
- جعل `ResultPublisher` غير متزامن: `publish()` يضع النتيجة في الطابور ويعود
  فوراً، وworker مستقل يعالج التخزين/التنبيهات في الخلفية مع
  `oldest_queue_age` في الحالة. أُزيل `drain()` من دورة الفحص ومن
  `CollectorService._run_loop()` حتى لا يؤخّر بطء webhook/التخزين دورة ping
  التالية (اختبار `tests/test_publisher_async.py`). عند الإيقاف يُفرَّغ
  الطابور المتبقي حتى لا تضيع آخر النتائج.
- توسيع `/metrics` (Prometheus): مقاييس Publisher
  (`nabd_publisher_pending/dropped_total/processed_total`) و
  `nabd_devices_up/down` و`nabd_alert_state_save_errors_total`.
- صيانة: `Database.upsert()` موحّد لـSQLite/PG مع ترحيل مواقع الكتابة
  المتكررة؛ وAPI عام لـ`FailureTracker` (`seed/snapshot`) بدل الاعتماد على
  تفاصيل داخلية في الاختبارات؛ وتسجيل فشل ترحيل كلمة المرور بعد الدخول؛ وفصل
  `nabd_alerts_unacked` عن `nabd_alerts_active{severity}`.
- `/metrics`: تخزين مؤقت (10 ثوانٍ) لنتيجة `active_alerts()` لتقليل حمل الاستعلام
  عند تكرار scrape.
- `/api/status`: تحذير `mfa_secret_in_config` عندما يكون MFA مفعّلاً والمفتاح
  مخزناً في `config.yaml` (وليس من `NABD_MFA_SECRET`) دون كشف قيمة السر.
- حفظ `config.yaml`: تشديد صلاحيات الملف إلى `0600` على الأنظمة غير Windows
  (best-effort) للحد من كشف الأسرار المحلية.
- `db._translate`: إزالة تحويلات `INSERT OR REPLACE` الخام بعد انتقال المسارات إلى
  `Database.upsert()`/SQL متوافق؛ وتحديث اختبار ترجمة PG ليتحقق من مسار upsert.
- جعل HTTP Basic Auth خياراً (`dashboard.basic_auth_enabled`, افتراضياً
  مفعّل للتوافق الخلفي) مع إبقاء جلسة الدخول ورموز API تعملان؛ وتظهر لوحة
  `/api/status` تحذيراً عندما يكون Basic Auth مفعّلاً بدون TLS.

### الجودة
- توسيع Ruff تدريجياً من القواعد الحرجة فقط إلى `F401/F841/B` (مع إصلاح
  الواردات/المتغيرات غير المستخدمة وبعض علل bugbear)، مع إبقاء `UP/I/SIM`
  للخطوات التالية لتجنب PR تنظيف ضخم.

### الأمان
- تجزئة كلمات مرور اللوحة (مدير/مشغّل/مشاهد) عبر PBKDF2-HMAC-SHA256 من
  مكتبة بايثون القياسية في `backend/core/passwords.py`، بصيغة
  `pbkdf2_sha256$260000$salt$hash`، بدل حفظها نصاً صريحاً في `config.yaml`.
- `role_for()` والمصادقة الأساسية تقبلان التجزئة والنص القديم معاً، وتُرحَّل
  كلمة المرور تلقائياً إلى تجزئة بعد أول دخول ناجح لكل دور (مع تجاهل الأدوار
  المعيّنة عبر متغيرات البيئة). حفظ كلمة مرور جديدة من الإعدادات يخزّنها
  مجزّأة مباشرة، مع اختبار `tests/test_passwords.py`.
- رفع تكرارات PBKDF2 إلى 600000 (OWASP) مع ترقية تلقائية عند الدخول التالي؛
  ودعم `NABD_*_PASSWORD_HASH` ومنع كتابة سر البيئة إلى `config.yaml` أثناء
  الترحيل.

### أُضيف
- دعم SNMPv3 اختياري عبر `pysnmp` (مجانية، رخصة BSD) مع إعداد `snmp.v3`
  وكلمات السر عبر متغيرات البيئة، وأولوية community الخاصة بكل جهاز.
- جدولة صيانة ذكية: نوافذ محددة بوقت لتغطية جهاز أو قسم (`group:`) أو نوع
  (`kind:`) أو كل الأجهزة (`all`). خلال النافذة يستمر جمع البيانات، وتُكتم
  الإشعارات، ويُستبعد الوقت من تقارير SLA. يمكن إلغاء النافذة فتتقصّر مدتها
  النشطة في سجل الصيانة وتُعاد حالة الصيانة الفعلية. تدعم الواجهة أيضاً
  النوافذ الأسبوعية المتكررة بالسبب والنطاقات الجديدة.

## [2.7] — 2026-12-08

### الأمان
- PostgreSQL: الافتراضي أصبح `sslmode=prefer` بدل `disable`.
- تحذير عند بدء التشغيل إذا كان SNMP community = `public`.
- أدوار أدق: مدير / مشغّل / مشاهد.
- التحقق بخطوتين (MFA/TOTP) اختياري للدخول.
- رموز API للتكاملات بدل مشاركة كلمة مرور اللوحة (مع انتهاء وصلاحيات لكل رمز).
- محاولات الدخول الفاشلة والمحظورة تُسجَّل في سجل التدقيق.
- رؤوس أمان إضافية: Content-Security-Policy و Permissions-Policy و HSTS عند HTTPS.
- حماية CSRF إضافية عبر `Sec-Fetch-Site`.

### أُضيف
- سجل تدقيق (Audit Log) لكل العمليات مع عرض في اللوحة.
- نوافذ صيانة أسبوعية متكررة (جهاز أو مجموعة) مع استثناء تلقائي من SLA.
- تصدير Prometheus `/metrics` جاهز لـ Grafana.
- تقرير ذكي (ملخص 24 ساعة/أسبوع) مع تصدير PDF/طباعة.
- تصدير SLA بصيغة CSV وHTML، مع MTTR/MTBF وأكثر الأجهزة سقوطاً.
- إشعارات Slack وMicrosoft Teams.
- تزامن النسخ الاحتياطي إلى مجلد خارجي (شبكة/SMB) + اختبار استعادة.
- تخصيص ودجات اللوحة، فلاتر محفوظة، وPWA (تثبيت + إشعارات نظام).
- عتبات افتراضية لكل نوع جهاز (سيرفر/سويتش/AP/راوتر).
- فصل CSS/JS إلى ملفات ثابتة مع إصدار تلقائي وكاش طويل.
- درجة ثقة رقمية للتشخيص وتقييم مستخدم (صحيح/غير صحيح/غير متأكد).

### أُصلح
- متغير غير معرّف عند نقل سجلات المتصلين بعد إعادة تسمية جهاز.
- `check_http()` كان يستخدم متغيراً غير معرّف.
- ترويسة SSE غير مسموحة في WSGI.
- استعلام الطول في SQL للـ rollup الساعي على PostgreSQL.

### الجودة
- اختبارات fuzz لمحلل BER/SNMP.
- Ruff في CI، تقرير تغطية، وملف `SECURITY.md`.

## [2.6] وما قبلها
- الإصدارات الأولى: مراقبة ping وSNMP، تشخيص الانقطاعات، خريطة الشبكة،
  تقارير SLA، دعم SQLite/PostgreSQL، Docker وCI. راجع تاريخ المستودع.
