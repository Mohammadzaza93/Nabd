# -*- coding: utf-8 -*-
"""صفحات وأيقونات ثابتة للوحة نبض — انتقلت من nabd.py (Batch A).

PAGE تُستدعى عبر nabd.py بعد تثبيت رقم الإصدار في روابط CSS/JS.
"""

FAVICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
    '<stop stop-color="#2f81f7"/><stop offset="1" stop-color="#8b5cf6"/>'
    '</linearGradient></defs>'
    '<rect width="64" height="64" rx="15" fill="#0b131e"/>'
    '<rect x="2" y="2" width="60" height="60" rx="14" fill="none" '
    'stroke="url(#g)" stroke-opacity=".55" stroke-width="2"/>'
    '<path d="M6 34h12l5-12 8 24 6-18 4 6h17" fill="none" stroke="url(#g)" '
    'stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)

LOGIN_PAGE = """<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8">
<script src="/static/boot.js?v=__V__"></script>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>تسجيل الدخول — نبض</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="نبض">
<meta name="theme-color" content="#0c1118">
<link href="/static/vendor/bootstrap.rtl.min.css?v=__V__" rel="stylesheet">

<link rel="stylesheet" href="/static/login.css?v=__V__"></head><body>
<div class="shell">
  <div class="hero">
    <div class="brand">
      <span class="logo" aria-hidden="true"><svg viewBox="0 0 64 64" fill="none"><path d="M5 34h13l5-13 9 26 7-19 4 6h16" stroke="currentColor" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
      <div><h1>نبض</h1><p>منصة مراقبة الشبكة</p></div>
    </div>
    <h2>راقب شبكتك بوضوح.<br>واكتشف العطل قبل أن يتوسع.</h2>
    <p class="lead">لوحة عربية لمراقبة الأجهزة والخوادم والكاميرات والروابط، مع تنبيهات وتشخيص وخريطة طوبولوجيا في مكان واحد.</p>
    <div class="features">
      <div class="feat"><span class="dot"></span><div><b>مراقبة حيّة</b><span>حالة الأجهزة، الاستجابة، والتنبيهات لحظة بلحظة.</span></div></div>
      <div class="feat"><span class="dot s-aff79b9e"></span><div><b>خريطة وتشخيص</b><span>افهم علاقة الأجهزة ببعضها واعرف سبب العطل بسرعة.</span></div></div>
    </div>
  </div>
  <form id="f">
    <div class="brand s-4e420aff">
      <span class="logo" aria-hidden="true"><svg viewBox="0 0 64 64" fill="none"><path d="M5 34h13l5-13 9 26 7-19 4 6h16" stroke="currentColor" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
      <div><h1>نبض</h1><p>منصة مراقبة الشبكة</p></div>
    </div>
    <div><h3>تسجيل الدخول</h3><p class="sub">أدخل كلمة مرور المدير أو المشغّل أو المشاهد للوصول إلى لوحة المراقبة.</p></div>
    <label>اسم المستخدم (اختياري)<input id="un" autocomplete="username" placeholder="اتركه فارغاً لكلمة مرور الدور"></label>
    <label>كلمة المرور<input id="pw" type="password" autocomplete="current-password" required autofocus placeholder="••••••••"></label>
    <label id="code-wrap" hidden>رمز التحقق (MFA)<input id="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456"></label>
    <button id="go" type="submit">دخول إلى اللوحة</button>
    <button id="passkey-go" type="button">🔑 الدخول بمفتاح مرور</button>
    <a class="app-link" href="/demo">▶ جرّب الديمو بدون تسجيل دخول</a>
    <a class="app-link" href="/welcome">التعرّف على Nabd ومزاياه</a>
    <a class="app-link" href="/app">📱 تثبيت التطبيق على الجوال</a>
    <p id="msg" role="alert"></p>
    <div class="foot">وصول آمن · جلسة محمية</div>
  </form>
</div>
<script src="/static/login.js?v=__V__" defer></script><script src="/static/i18n.js?v=__V__" defer></script></body></html>
"""

MARKETING_PAGE = """<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8">
<script src="/static/boot.js?v=__V__"></script><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="نبض — منصة عربية احترافية لمراقبة الشبكات والأجهزة والتنبيهات والتقارير.">
<meta name="theme-color" content="#08111f"><title>نبض — رؤية أوضح لشبكتك</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/marketing.css?v=__V__"><link rel="stylesheet" href="/static/plans.css?v=__V__"></head><body><div class="wrap">
<nav class="nav"><a class="brand" href="/welcome" aria-label="نبض"><span class="logo"><svg viewBox="0 0 64 64" fill="none"><path d="M5 34h13l5-13 9 26 7-19 4 6h16" stroke="currentColor" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/></svg></span><span><b>نبض</b><small>منصة مراقبة الشبكة</small></span></a><div class="nav-actions"><a class="btn" href="#features">المزايا</a><a class="btn" href="#plans">الخطط</a><a class="btn" href="/demo">جرّب الديمو</a><a class="btn primary" href="/login">دخول إلى اللوحة</a></div></nav>
<main><section class="hero"><div><span class="eyebrow">رؤية أوضح · استجابة أسرع</span><h1>اعرف ما يحدث في شبكتك <em>قبل أن يتصل بك العميل.</em></h1><p class="lead">نبض منصة عربية احترافية لمراقبة الشبكات والأجهزة والروابط والخدمات من مكان واحد — مع تنبيهات ذكية وتشخيص واضح وتقارير جاهزة.</p><div class="hero-actions"><a class="btn primary" href="/demo">▶ جرّب الديمو الآن</a><a class="btn" href="/login">ابدأ إعداد شبكتك</a><a class="btn" href="#features">اكتشف كيف يعمل</a></div><div class="proof"><span><i></i> مراقبة حيّة</span><span><i></i> بياناتك داخل بنيتك</span><span><i></i> بدون تعقيد</span></div></div><div class="visual" aria-label="معاينة لوحة Nabd"><div class="dash"><div class="dash-top"><span class="dots"><i></i><i></i><i></i></span><span>نبض · مراقبة الشبكة</span></div><div class="dash-body"><div class="dash-nav"><i></i><i></i><i></i><i></i><i></i><i></i></div><div class="dash-main"><div class="mini-hero"></div><div class="mini-cards"><div class="mini-card"></div><div class="mini-card"></div><div class="mini-card"></div></div><div class="mini-table"><i></i><i></i><i></i><i></i></div></div></div></div></div></section>
<section class="section" id="features"><div class="section-head"><span class="eyebrow">من أول فحص إلى تقرير الإدارة</span><h2>كل ما تحتاجه لمراقبة احترافية</h2><p>أدوات عملية تساعد فريقك على اكتشاف المشكلة وفهم سببها والتصرف قبل أن تتوسع.</p></div><div class="grid"><article class="feature"><div class="ico">◉</div><h3>مراقبة الأجهزة والخدمات</h3><p>Ping وSNMP وفحص الخدمات ومؤشرات CPU والذاكرة والمنافذ والحركة في لوحة واحدة.</p></article><article class="feature"><div class="ico">⚡</div><h3>تنبيهات قابلة للتنفيذ</h3><p>تنبيهات Telegram والبريد وWebhook مع فترات تهدئة ووضع صيانة لمنع الضجيج.</p></article><article class="feature"><div class="ico">⌁</div><h3>تشخيص السبب الجذري</h3><p>اعرف الجهاز الأب والأجهزة المتأثرة بدل التعامل مع عشرات الإنذارات المنفصلة.</p></article><article class="feature"><div class="ico">▦</div><h3>تقارير SLA واضحة</h3><p>توفر يومي وأسبوعي وشهري، أزمنة التوقف، MTTR وتصدير CSV وتقارير قابلة للطباعة.</p></article><article class="feature"><div class="ico">⌘</div><h3>خريطة الشبكة</h3><p>عرض تفاعلي للعلاقات بين الأجهزة والمجموعات مع اكتشاف الروابط عند توفرها.</p></article><article class="feature"><div class="ico">⌕</div><h3>أمان ونسخ احتياطي</h3><p>جلسات وصلاحيات وMFA وCSRF ونسخ احتياطية مشفرة بمفتاح خارجي.</p></article></div></section>
<section class="section"><div class="section-head"><span class="eyebrow">مصمم لواقع الشبكات</span><h2>مناسب لمن يحتاج رؤية مستمرة</h2></div><div class="usecases"><div class="usecase"><b>مزودو الإنترنت</b><span>راقب الأبراج والروابط ونقاط الوصول والعملاء.</span></div><div class="usecase"><b>الشركات الصغيرة</b><span>احمِ الخوادم والكاميرات والإنترنت دون فريق NOC كامل.</span></div><div class="usecase"><b>فرق تقنية المعلومات</b><span>اختصر زمن اكتشاف العطل والتواصل بين الفريق.</span></div><div class="usecase"><b>المؤسسات والفروع</b><span>وحّد الرؤية والتقارير عبر مواقع متعددة.</span></div></div></section>
<section class="section" id="plans"><div class="section-head"><span class="eyebrow">أسعار واضحة</span><h2>ابدأ مجاناً وتوسّع بثقة</h2><p>تجربة كاملة 14 يوماً على شبكتك الحقيقية، وضمان استرجاع 30 يوماً. بدون بطاقة ائتمان.</p></div><div class="plans">
<article class="plan"><h3>المجانية</h3><p class="price">0$<small> للأبد</small></p><p class="plan-desc">حتى 10 أجهزة — للتجربة والشبكات الصغيرة.</p><ul><li>مراقبة وتنبيهات أساسية</li><li>لوحة عربية وإنجليزية</li><li>الوضع البسيط للعملاء</li></ul><a class="btn" href="/demo">جرّب الديمو</a></article>
<article class="plan"><h3>الأساسية</h3><p class="price">99$<small> سنوياً</small></p><p class="price-syp">داخل سوريا: 14,100 ل.س جديدة سنوياً</p><p class="plan-desc">حتى 50 جهازاً — للمكاتب والمحلات والكاميرات.</p><ul><li>تنبيه واتساب وتيليجرام</li><li>تقارير ونسخ احتياطية</li><li>دعم بالعربي</li></ul><a class="btn" href="/login">ابدأ التجربة المجانية</a></article>
<article class="plan featured"><span class="plan-badge">الأكثر طلباً</span><h3>الاحترافية</h3><p class="price">249$<small> سنوياً</small></p><p class="price-syp">داخل سوريا: 35,500 ل.س جديدة سنوياً</p><p class="plan-desc">حتى 200 جهاز — لشركات الإنترنت والفروع.</p><ul><li>SNMP وخريطة وتشخيص أعطال</li><li>تقارير SLA مجدولة</li><li>حسابات وصلاحيات وMFA</li></ul><a class="btn primary" href="/login">ابدأ التجربة المجانية</a></article>
<article class="plan"><h3>مزودو الخدمة</h3><p class="price">مخصص</p><p class="plan-desc">أجهزة غير محدودة — للمشغلين ومزودي الإنترنت.</p><ul><li>هوية وتقارير باسمك</li><li>تركيب ودعم أولوية</li><li>تكاملات مخصصة</li></ul><a class="btn" href="/login">اطلب عرضاً مخصصاً</a></article>
</div><p class="plans-note">خارج سوريا الأسعار بالدولار، وداخل سوريا ما يعادلها بالليرة السورية الجديدة حسب سعر الصرف يوم الدفع (اليوم 1$ ≈ 142.5 ل.س). كل الخطط تعمل داخل شبكتك وبياناتك تبقى عندك.</p></section>
<section class="cta"><div><h2>جاهز لرؤية أفضل لشبكتك؟</h2><p>ثبّت Nabd داخل بيئتك وابدأ بإضافة أول جهاز خلال دقائق.</p></div><a class="btn primary" href="/login">انتقل إلى لوحة المراقبة</a></section></main>
<footer class="foot"><span>© نبض — مراقبة الشبكة بوضوح وثقة</span><span><a href="/login">دخول آمن</a> · يعمل محليًا أو عبر Docker</span></footer></div><script src="/static/i18n.js?v=__V__" defer></script></body></html>"""

PAGE = """<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8">
<script src="/static/boot.js?v=__V__"></script>
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#0a1118">
<title>نبض — مراقبة الشبكة</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="نبض">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">

<link href="/static/vendor/bootstrap.rtl.min.css?v=__V__" rel="stylesheet">
<link rel="stylesheet" href="/static/app.css?v=__V__"></head><body>
<svg class="s-6b99de8b" xmlns="http://www.w3.org/2000/svg"><symbol id="i-devices" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></symbol><symbol id="i-incidents" viewBox="0 0 24 24"><path d="M13 2 4 14h7l-1 8 9-12h-7z"/></symbol><symbol id="i-infra" viewBox="0 0 24 24"><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01M8 9a6 6 0 0 1 8 0M5 6a10 10 0 0 1 14 0"/></symbol><symbol id="i-clients" viewBox="0 0 24 24"><path d="M2 8.5a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0M12 19.5h.01"/></symbol><symbol id="i-logout" viewBox="0 0 24 24"><path d="M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10"/></symbol><symbol id="i-map" viewBox="0 0 24 24"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 8v4M5 16v-2h14v2"/></symbol><symbol id="i-reports" viewBox="0 0 24 24"><path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/></symbol><symbol id="i-alerts" viewBox="0 0 24 24"><path d="M6 9a6 6 0 0 1 12 0c0 6 2 7 2 8H4c0-1 2-2 2-8M10 21h4"/></symbol><symbol id="i-events" viewBox="0 0 24 24"><path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/></symbol><symbol id="i-db" viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></symbol><symbol id="i-more" viewBox="0 0 24 24"><path d="M5 12h.01M12 12h.01M19 12h.01"/></symbol><symbol id="i-health" viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></symbol><symbol id="i-net" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></symbol><symbol id="i-settings" viewBox="0 0 24 24"><path d="M4 6h10M18 6h2M4 12h2M10 12h10M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="8" cy="12" r="2"/><circle cx="18" cy="18" r="2"/></symbol><symbol id="i-pause" viewBox="0 0 24 24"><path d="M9 5v14M15 5v14"/></symbol><symbol id="i-play" viewBox="0 0 24 24"><path d="M7 5l12 7-12 7z"/></symbol><symbol id="i-refresh" viewBox="0 0 24 24"><path d="M20 12a8 8 0 1 1-2.3-5.6M20 3v4h-4"/></symbol><symbol id="i-theme" viewBox="0 0 24 24"><path d="M21 13A9 9 0 1 1 11 3a7 7 0 0 0 10 10z"/></symbol><symbol id="i-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol><symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></symbol><symbol id="i-edit" viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16zM13 7l4 4"/></symbol><symbol id="i-trash" viewBox="0 0 24 24"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></symbol><symbol id="i-check" viewBox="0 0 24 24"><path d="M5 13l4 4 10-10"/></symbol><symbol id="i-warn" viewBox="0 0 24 24"><path d="M12 4 2 20h20zM12 10v4M12 17h.01"/></symbol><symbol id="i-chevron" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></symbol><symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></symbol></svg>
<div id="toastBox" class="toasts" aria-live="polite" aria-atomic="false"></div>
<header>
  <button id="nav-toggle" class="btn ghost icon nav-toggle" type="button" aria-label="فتح القائمة" aria-controls="sidebar" aria-expanded="false">
    <svg class="i" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
  </button>
  <div class="brand">
    <span class="logo" aria-hidden="true"><svg viewBox="0 0 64 64" fill="none">
      <path d="M5 34h13l5-13 9 26 7-19 4 6h16" stroke="currentColor" stroke-width="5"
            stroke-linecap="round" stroke-linejoin="round"/></svg></span>
    <div><h1>نبض</h1><p>مراقبة الشبكة</p></div>
  </div>
  <div class="head-right">
    <label class="head-search" title="بحث عن جهاز">
      <span class="head-search-label">بحث عن جهاز</span>
      <input id="global-q" type="search" placeholder="الاسم أو IP..." aria-label="بحث عن جهاز">
    </label>
    <div class="head-status">
      <span id="conn" class="conn live">مباشر</span>
      <span id="upd" class="muted"></span>
      <button id="snmpchip" class="btn ghost snmp-chip" type="button" title="الأجهزة المستجيبة لـ SNMP في آخر دورة فحص (اضغط للتحديث)">SNMP</button>
      <button id="alertchip" class="btn ghost snmp-chip" type="button" title="مركز التنبيهات" aria-label="مركز التنبيهات"><svg class="i" aria-hidden="true"><use href="#i-alerts"/></svg><span id="alertchip-n">0</span></button>
    </div>
    <div class="head-actions">
      <button id="netbtn" class="btn ghost" type="button" title="فحص الشبكة والاكتشاف" aria-label="الشبكة"><svg class="i" aria-hidden="true"><use href="#i-net"/></svg><span class="btn-label">الشبكة</span></button>
      <button id="settingsbtn" class="btn ghost" type="button" title="الإعدادات والإشعارات" aria-label="الإعدادات"><svg class="i" aria-hidden="true"><use href="#i-settings"/></svg><span class="btn-label">الإعدادات</span></button>
      <button id="soundbtn" class="btn ghost" type="button" title="تنبيه صوتي عند سقوط جهاز حرج" aria-label="تنبيه صوتي">🔔</button>
      <button id="nocbtn" class="btn ghost" type="button" title="وضع شاشة المراقبة (NOC)" aria-label="وضع NOC">🖥</button>
      <button id="logoutbtn" class="btn ghost" type="button" title="تسجيل الخروج" aria-label="تسجيل الخروج" hidden><svg class="i" aria-hidden="true"><use href="#i-logout"/></svg></button>
      <button id="themebtn" class="btn ghost" type="button" title="الوضع الفاتح / الداكن" aria-label="تبديل المظهر"><svg class="i" aria-hidden="true"><use href="#i-theme"/></svg></button>
      <button id="installbtn" class="btn ghost" type="button" title="تطبيق الجوال — تثبيت مباشر بدون متجر" aria-label="تطبيق الجوال"><span aria-hidden="true">📱</span><span class="btn-label">تطبيق</span></button>
      <button id="pause" class="btn ghost" type="button" title="إيقاف التحديث مؤقتاً" aria-label="إيقاف التحديث"><svg class="i" aria-hidden="true"><use href="#i-pause"/></svg></button>
      <button id="refresh" class="btn primary" type="button" aria-label="تحديث"><svg class="i" aria-hidden="true"><use href="#i-refresh"/></svg><span class="btn-label">تحديث</span></button>
    </div>
  </div>
</header>
<div class="wrap">
  <div id="err" class="err" hidden></div>
  <div id="demowarn" class="warnbox" hidden>
    <span>وضع العرض التجريبي — الأجهزة المعروضة عيّنات للتجربة والقراءة فقط.</span>
    <a class="btn mini" href="/demo/exit">الخروج من الديمو</a>
  </div>
  <div id="updatewarn" class="warnbox" hidden>
    <span id="updatewarn-text">يتوفر تحديث جديد لنبض.</span>
    <a class="btn mini" id="updatewarn-link" href="#" target="_blank" rel="noopener">عرض الإصدار</a>
    <button type="button" class="btn mini" id="updatewarn-dismiss">لاحقاً</button>
  </div>
  <div id="backupwarn" class="warnbox" hidden>
    <span id="backupwarn-text">النسخ الاحتياطي لإعدادات الأجهزة غير مفعّل.</span>
    <button type="button" class="btn mini" id="backupwarn-open">فتح الإعدادات</button>
    <button type="button" class="btn mini" id="backupwarn-dismiss">لاحقاً</button>
  </div>
  <div id="authwarn" class="warnbox" hidden>
    <span>اللوحة بلا كلمة مرور: أي جهاز على الشبكة يستطيع تعديلها أو حذف أجهزتها.</span>
    <button type="button" class="btn mini" id="authwarn-fix">تعيين كلمة مرور</button>
  </div>

  <div class="shell">
  <div id="nav-overlay" class="nav-overlay" hidden></div>
  <nav class="views sidebar" id="views" aria-label="أقسام اللوحة">
    <div class="nav-cap">المراقبة</div>
    <button type="button" data-view="devices" class="active"><svg class="i" aria-hidden="true"><use href="#i-devices"/></svg><span>الأجهزة</span></button>
    <button type="button" data-view="problems" class=""><svg class="i" aria-hidden="true"><use href="#i-warn"/></svg><span>حل المشاكل</span> <span id="problems-badge" class="badge zero">0</span></button>
    <button type="button" data-view="incidents" class=""><svg class="i" aria-hidden="true"><use href="#i-incidents"/></svg><span>الانقطاعات</span><b id="incnav-n" class="nav-badge" hidden>0</b></button>
    <button type="button" data-view="infra" class=""><svg class="i" aria-hidden="true"><use href="#i-infra"/></svg><span>السويتشات</span></button>
    <button type="button" data-view="clients" class=""><svg class="i" aria-hidden="true"><use href="#i-clients"/></svg><span>المتصلون</span></button>
    <button type="button" data-view="alerts" class=""><svg class="i" aria-hidden="true"><use href="#i-alerts"/></svg><span>التنبيهات</span> <span id="alerts-badge" class="badge zero">0</span></button>
    <button type="button" data-view="health" class="extra"><svg class="i" aria-hidden="true"><use href="#i-health"/></svg><span>الصحة</span></button>
    <button type="button" data-view="apm" class="extra"><svg class="i" aria-hidden="true"><use href="#i-health"/></svg><span>APM</span></button>
    <button type="button" data-view="map" class="extra"><svg class="i" aria-hidden="true"><use href="#i-map"/></svg><span>الخريطة</span></button>
    <div class="nav-cap">السجلات</div>
    <button type="button" data-view="reports" class="extra"><svg class="i" aria-hidden="true"><use href="#i-reports"/></svg><span>التقارير</span></button>
    <button type="button" data-view="events" class="extra"><svg class="i" aria-hidden="true"><use href="#i-events"/></svg><span>السجل</span></button>
    <button type="button" data-view="audit" class="extra"><svg class="i" aria-hidden="true"><use href="#i-more"/></svg><span>التدقيق</span></button>
    <button type="button" data-view="db" class="extra"><svg class="i" aria-hidden="true"><use href="#i-db"/></svg><span>البيانات</span></button>
    <button type="button" class="more-btn" id="more-btn" aria-expanded="false"><svg class="i" aria-hidden="true"><use href="#i-more"/></svg><span>المزيد</span></button>
    <button type="button" id="simple-toggle" class="more-btn" aria-pressed="false"><span>الوضع البسيط للعملاء</span></button>
    <div class="nav-foot"><span class="pulse"></span><span>المراقبة نشطة</span><small id="nav-ver">v2.6</small></div>
  </nav>
  <main class="main">

  <section id="view-devices" class="view">
  <section id="hero" class="hero widget-block" data-widget="hero" aria-live="polite">
    <span class="hero-dot"><svg class="i" aria-hidden="true"><use id="hero-icon" href="#i-refresh"/></svg></span>
    <div><h2 id="hero-title">جارٍ فحص الشبكة…</h2><p id="hero-sub"></p></div>
    <div id="net" class="net unknown">
      <span id="net-ico" hidden></span>
      <div><strong id="net-title">حالة الإنترنت قيد الفحص</strong><div id="net-sub" class="muted"></div></div>
    </div>
  </section>

  <section id="onboarding" class="onboarding widget-block" hidden aria-labelledby="onboarding-title">
    <div class="onboarding-copy">
      <span class="onboarding-kicker">ابدأ خلال دقائق</span>
      <h2 id="onboarding-title">حوّل Nabd إلى مركز مراقبة شبكتك</h2>
      <p>أضف أول جهاز، ثم اترك Nabd يراقب التوفر والأداء ويرسل التنبيهات عند حدوث المشكلة.</p>
    </div>
    <div class="onboarding-steps" aria-label="خطوات الإعداد">
      <div class="onboarding-step"><b>01</b><span><strong>أضف جهازًا</strong><small>راوتر، سويتش، سيرفر أو كاميرا</small></span></div>
      <div class="onboarding-step"><b>02</b><span><strong>اضبط العلاقة</strong><small>المجموعات والتبعية وSNMP اختياريًا</small></span></div>
      <div class="onboarding-step"><b>03</b><span><strong>راقب بثقة</strong><small>تنبيهات وتقارير وخريطة حيّة</small></span></div>
    </div>
    <div class="onboarding-actions">
      <button id="onboard-add" class="btn primary admin-only" type="button"><svg class="i" aria-hidden="true"><use href="#i-plus"/></svg>إضافة أول جهاز</button>
      <button id="onboard-scan" class="btn ghost admin-only" type="button"><svg class="i" aria-hidden="true"><use href="#i-net"/></svg>اكتشاف الشبكة</button>
      <span class="onboarding-note">لا توجد بيانات تجريبية — تبقى بياناتك تحت سيطرتك.</span>
    </div>
  </section>

  <section class="cards widget-block" id="summary-cards" data-widget="cards">
    <div class="card neutral clickable" data-filter="all" role="button" tabindex="0" title="عرض كل الأجهزة"><span class="k">إجمالي الأجهزة</span><b id="c-total">0</b></div>
    <div class="card ok clickable" data-filter="up" role="button" tabindex="0" title="عرض الأجهزة التي تعمل"><span class="k">تعمل</span><b id="c-up">0</b></div>
    <div class="card bad clickable" data-filter="down" role="button" tabindex="0" title="عرض الأجهزة المتوقفة"><span class="k">متوقفة</span><b id="c-down">0</b></div>
    <div class="card warn clickable" data-filter="unreachable" role="button" tabindex="0" title="عرض الأجهزة التي لا يمكن الوصول إليها"><span class="k">لا يمكن الوصول إليها</span><b id="c-unreachable">0</b></div>
    <div class="card clickable" data-filter="unknown" role="button" tabindex="0" title="عرض الأجهزة قيد الفحص"><span class="k">قيد الفحص</span><b id="c-unknown">0</b></div>
  </section>

  <div id="problems-panel" class="problems-panel widget-block" data-widget="problems" hidden></div>

  <div class="card widget-block s-d6f2af6e" id="links-card" data-widget="links">
    <div class="s-34136d3c">
      <h3 class="s-11696618">روابط الأبراج / Starlink</h3>
      <span class="hint" id="links-summary"></span>
    </div>
    <div id="links-list" class="alerts s-d2c171b1"></div>
  </div>

  <div class="card widget-block s-d6f2af6e" id="top-hosts-card" data-widget="tophosts">
    <div class="s-34136d3c">
      <h3 class="s-11696618">أهم الأجهزة والمشاكل</h3>
      <div class="rowline s-ca6f5db4">
        <input class="s-532b4039" id="top-hosts-q" placeholder="بحث...">
        <select id="top-hosts-filter">
          <option value="all">الكل</option>
          <option value="problems">مشاكل فقط</option>
          <option value="down">متوقف/غير متاح</option>
          <option value="snmp">SNMP فقط</option>
        </select>
        <select id="top-hosts-sort">
          <option value="score">الأهم أولاً</option>
          <option value="alerts">التنبيهات</option>
          <option value="cpu">CPU</option>
          <option value="mem">RAM</option>
          <option value="latency">Latency</option>
          <option value="loss">Loss/Fails</option>
          <option value="name">الاسم</option>
        </select>
      </div>
    </div>
    <div class="hint">ملخص موحّد لكل جهاز: الحالة، CPU/RAM، التأخير، الفشل/الخسارة، والتنبيهات.</div>
    <div class="s-ed9fe1ea">
      <table class="tbl" id="top-hosts-table">
        <thead><tr>
          <th>الجهاز</th><th>الحالة</th><th>CPU</th><th>RAM</th><th>Latency</th><th>Loss/Fails</th><th>Alerts</th><th>المجموعة</th>
        </tr></thead>
        <tbody id="top-hosts-body"></tbody>
      </table>
    </div>
  </div>

  <details id="summary" class="summary widget-block" data-widget="summary" open>
    <summary>ملخص الأسبوع</summary>
    <div class="summary-grid">
      <div class="panel"><h3>انقطاعات الأجهزة يومياً</h3><div id="sum-days" class="daybars"></div>
        <div id="sum-read" class="muted" aria-live="polite"></div></div>
      <div class="panel"><h3>الأكثر انقطاعاً</h3><div id="sum-top" class="meters"></div></div>
      <div class="panel"><h3>حالة المجموعات</h3><div id="sum-groups" class="meters"></div></div>
    </div>
  </details>

  <div class="bar">
    <button id="add" class="btn primary" type="button"><svg class="i" aria-hidden="true"><use href="#i-plus"/></svg>إضافة جهاز</button>
    <input type="search" id="q" placeholder="بحث بالاسم أو العنوان أو المجموعة…" aria-label="بحث">
    <select id="group" aria-label="المجموعة"><option value="">كل المجموعات</option></select>
    <select id="kindFilter" aria-label="النوع">
      <option value="">كل الأنواع</option>
      <option value="router">راوتر / MikroTik</option>
      <option value="switch">سويتش</option>
      <option value="ap">نقطة وصول / واي فاي</option>
      <option value="server">سيرفر</option>
      <option value="camera">كاميرا</option>
      <option value="nvr">NVR</option>
      <option value="dvr">DVR</option>
      <option value="printer">طابعة</option>
      <option value="pc">كمبيوتر</option>
      <option value="ups">UPS</option>
      <option value="internet">إنترنت</option>
      <option value="isp">مزود/إنترنت</option>
      <option value="tower">برج</option>
      <option value="dish">صحن/رابط لاسلكي (PTP)</option>
      <option value="sector">قطاع/AP</option>
      <option value="starlink">Starlink</option>
      <option value="links">أبراج وروابط (Tower/Dish/Starlink)</option>
      <option value="device">جهاز</option>
    </select>
    <select id="filter" aria-label="الحالة">
      <option value="all">كل الحالات</option>
      <option value="problems">المشاكل فقط</option>
      <option value="down">متوقف</option>
      <option value="unreachable">لا يمكن الوصول</option>
      <option value="up">يعمل</option>
      <option value="unknown">قيد الفحص</option>
    </select>
    <select id="sort" aria-label="الترتيب">
      <option value="status">الحالة أولاً</option>
      <option value="name">الاسم</option>
      <option value="latency">الأبطأ أولاً</option>
    </select>
    <button id="customize-btn" class="btn ghost mini" type="button" title="إظهار/إخفاء ودجات اللوحة">تخصيص</button>
    <span id="count" class="muted s-8c5865f3"></span>
  </div>
  <div class="filters-meta" id="filters-meta">
    <span class="chip" id="active-filters" hidden></span>
    <button id="clear-filters" class="btn mini linkish" type="button" hidden>مسح الفلاتر</button>
    <button id="save-filter" class="btn mini" type="button">حفظ الفلتر</button>
  </div>
  <div id="saved-filters" class="saved-filters"></div>
  <div class="quick-filters" id="quick-filters" aria-label="فلاتر سريعة">
    <button type="button" class="qf active" data-qf="all">الكل</button>
    <button type="button" class="qf" data-qf="down">متوقفة</button>
    <button type="button" class="qf" data-qf="slow">بطيئة</button>
    <button type="button" class="qf" data-qf="camera">كاميرات</button>
    <button type="button" class="qf" data-qf="router">راوترات</button>
  </div>


  <div class="scroll devices"><table>
    <thead><tr><th>الحالة</th><th>الاسم</th><th>العنوان</th><th class="col-kind">النوع</th>
    <th class="col-group">المجموعة</th><th class="col-parent">يتبع</th><th>التأخير</th><th>المدة</th>
    <th class="col-seen">آخر ظهور</th><th class="col-act">إجراءات</th></tr></thead>
    <tbody id="tb"></tbody>
  </table></div>

  <div class="widget-block" data-widget="talkers" id="widget-talkers">
  <h2 id="talkers-title">أعلى استهلاك للحركة الآن <span class="muted">(SNMP)</span></h2>
  <div id="talkers" class="talkers"></div>

  </div>

  <!-- Widget: أكثر المنافذ أخطاءً (FCS/Errors) -->
  <div class="card widget-block s-d6f2af6e" id="widget-top-error-ports">
    <div class="s-34136d3c">
      <h3 class="s-11696618">أكثر المنافذ أخطاءً <span class="muted">(SNMP)</span></h3>
      <span class="hint" id="top-error-ports-summary"></span>
    </div>
    <div id="top-error-ports-list" class="alerts s-d2c171b1"></div>
  </div>

  <!-- Widget: أجهزة غير مستجيحة SNMP -->
  <div class="card widget-block s-d6f2af6e" id="widget-snmp-down">
    <div class="s-34136d3c">
      <h3 class="s-11696618">أجهزة غير مستجيحة لـ SNMP <span class="muted">(تنبيه سريع)</span></h3>
      <span class="hint" id="snmp-down-summary"></span>
    </div>
    <div id="snmp-down-list" class="alerts s-d2c171b1"></div>
  </div>

  <!-- Widget: تجميع الأجهزة حسب المجموعة -->
  <div class="card widget-block s-d6f2af6e" id="widget-group-summary">
    <div class="s-34136d3c">
      <h3 class="s-11696618">الأجهزة حسب المجموعة</h3>
      <span class="hint" id="group-summary-summary"></span>
    </div>
    <div id="group-summary-list" class="rowline s-04c34c1b"></div>
  </div>
  <div class="card widget-block s-d6f2af6e" id="svcq-card" data-widget="svcq">
    <div class="s-34136d3c">
      <div>
        <h2 class="s-11696618">جودة الإنترنت والخدمات</h2>
        <div class="hint">فحص DNS/إنترنت/HTTP/TCP/SMTP/DB مع حالة واضحة وزمن الاستجابة.</div>
      </div>
      <div class="rowline s-ca6f5db4">
        <button type="button" class="btn ghost mini" id="svcq-templates">قوالب جاهزة</button>
        <button type="button" class="btn ghost mini" id="svcq-refresh">تحديث</button>
      </div>
    </div>
    <div class="rowline s-340bde38">
      <button type="button" class="btn ghost mini active" data-svcq-filter="all" id="svcq-f-all">الكل</button>
      <button type="button" class="btn ghost mini" data-svcq-filter="down" id="svcq-f-down">متوقف</button>
      <button type="button" class="btn ghost mini" data-svcq-filter="warn" id="svcq-f-warn">تحذير</button>
      <button type="button" class="btn ghost mini" data-svcq-filter="ok" id="svcq-f-ok">سليم</button>
      <span class="hint" id="svcq-summary"></span>
    </div>
    <div id="svcq-list" class="alerts s-d2c171b1"></div>
  </div>

    <div class="widget-block" data-widget="events" id="widget-events">
<h2>آخر الأحداث <span id="evcount" class="muted"></span></h2>
  <div class="scroll"><table class="stack">
    <thead><tr><th>منذ</th><th>الجهاز</th><th>الحدث</th></tr></thead>
    <tbody id="ev"></tbody>
  </table></div>
  </div>
  </section>

  <section id="view-problems" class="view" hidden>
    <div class="viewhead">
      <h2>حل المشاكل</h2>
      <span class="hint" id="problems-summary">جارٍ فحص الشبكة…</span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="problems-refresh">إعادة الفحص</button>
    </div>
    <p class="hint">كل بطاقة تجيب: وين المشكلة بالضبط، شو هي وسببها المرجّح، وكيف تنحل خطوة بخطوة — ومتى تصعّد للفني.</p>
    <div id="problems-list" class="fix-list" aria-live="polite"></div>
  </section>

  <section id="view-clients" class="view" hidden>
    <div class="viewhead"><h2>المتصلون بنقاط الوصول</h2><span id="cl-hint" class="muted"></span></div>
    <div class="cards" id="cl-cards"></div>
    <div class="bar">
      <input id="cl-q" type="search" placeholder="بحث بالاسم أو IP أو MAC أو اسم الشبكة…">
      <select id="cl-ap" aria-label="نقطة الوصول"><option value="">كل نقاط الوصول</option></select>
      <select id="cl-state" aria-label="حالة الاتصال">
        <option value="">كل الحالات</option><option value="connected">متصل</option>
        <option value="weak">إشارة ضعيفة</option><option value="left">غير متصل</option>
        <option value="unknown">غير مؤكد</option><option value="new">غير معروف</option>
      </select>
      <button type="button" class="btn admin-only" id="cl-allknown">اعتبار الكل معروفاً</button>
    </div>
    <div id="cl-list" class="view"></div>
  </section>

  <section id="view-incidents" class="view" hidden>
    <div class="viewhead">
      <h2>الانقطاعات وأسبابها</h2>
      <span class="hint">السبب «مرجّح» ويعتمد على الأدلة المتاحة. اضغط «التفاصيل» لرؤيتها.</span>
    </div>
    <div class="bar">
      <input type="search" id="in-q" placeholder="بحث بالجهاز أو العنوان أو السبب…" aria-label="بحث في الانقطاعات">
      <select id="in-state" aria-label="حالة الانقطاع"><option value="all">الكل</option><option value="open">مستمر الآن</option><option value="closed">انتهى</option></select>
      <select id="in-kind" aria-label="نوع الانقطاع"><option value="">كل الأنواع</option><option value="device">جهاز</option><option value="port">منفذ</option><option value="reboot">إعادة تشغيل</option></select>
      <select id="in-days" aria-label="المدة"><option value="1">24 ساعة</option><option value="7" selected>7 أيام</option><option value="30">30 يوماً</option></select>
      <span id="in-count" class="muted s-8c5865f3"></span>
    </div>
    <div id="in-list" class="inc-list"></div>
  </section>

  <section id="view-infra" class="view" hidden>
    <div class="viewhead">
      <h2>السويتشات ونقاط الوصول</h2>
      <span class="hint" id="if-hint"></span>
    </div>
    <div class="bar">
      <input type="search" id="if-q" placeholder="بحث بالاسم أو العنوان أو المنفذ أو العميل…" aria-label="بحث">
      <select id="if-type" aria-label="النوع"><option value="">الكل</option><option value="switch">سويتشات</option><option value="ap">أكسس بوينت</option><option value="router">راوترات</option></select>
      <select id="if-state" aria-label="الحالة"><option value="all">كل الحالات</option><option value="problems">المشاكل فقط</option></select>
    </div>
    <div id="if-list" class="infra-grid"></div>
  </section>

  <section id="view-map" class="view" hidden>
    <div class="viewhead">
      <h2>خريطة الشبكة</h2>
      <span class="hint" id="map-hint">اسحب العقد لإعادة ترتيبها، واضغط عقدة لعرض تفاصيلها.</span>
      <span class="spacer"></span>
      <input class="s-132d318f" type="search" id="map-q" placeholder="بحث بالاسم أو IP" aria-label="بحث في الخريطة">
      <select id="map-status" aria-label="حالة الأجهزة في الخريطة">
        <option value="all">كل الحالات</option>
        <option value="problems">المشاكل فقط</option>
        <option value="down">متوقف</option>
        <option value="unreachable">لا يمكن الوصول</option>
        <option value="up">يعمل</option>
        <option value="unknown">قيد الفحص</option>
        <option value="maint">وضع صيانة</option>
      </select>
      <select id="map-group" aria-label="مجموعة الأجهزة في الخريطة"><option value="">كل المجموعات</option></select>
      <select id="map-grouping" aria-label="تجميع الخريطة">
        <option value="group">تجميع حسب المجموعة</option>
        <option value="none">بدون تجميع</option>
      </select>
      <button type="button" class="btn ghost mini" id="map-zoom-out" title="تصغير">－</button>
      <span class="map-zoom-label" id="map-zoom-label">100%</span>
      <button type="button" class="btn ghost mini" id="map-zoom-in" title="تكبير">＋</button>
      <button type="button" class="btn ghost mini" id="map-zoom-reset" title="إعادة الزوم">100%</button>
      <button type="button" class="btn ghost mini" id="map-fit">ملاءمة</button>
      <button type="button" class="btn ghost mini" id="map-reset">إعادة ترتيب</button>
      <button type="button" class="btn mini" id="map-discover">اكتشاف الروابط (LLDP/CDP)</button>
    </div>
    <div class="map-shell">
      <div class="mapwrap" id="mapwrap"></div>
      <div class="map-overlay">
        <span class="map-overlay-pill"><svg class="i" aria-hidden="true"><use href="#i-map"/></svg>عرض حي للشبكة</span>
        <div class="map-stats" id="map-stats" aria-label="ملخص حالات الخريطة"></div>
      </div>
    </div>
    <div class="map-legend" aria-label="دليل ألوان الخريطة">
      <span class="map-key"><i class="s-441310e8"></i>يعمل</span>
      <span class="map-key"><i class="s-1eb88e7c"></i>متوقف</span>
      <span class="map-key"><i class="s-f31960ac"></i>لا يمكن الوصول</span>
      <span class="map-key"><i class="s-3f344cdb"></i>قيد الفحص</span>
      <span class="map-key"><i class="s-b4f7e365"></i>وضع صيانة</span>
      <span class="map-key muted">الخطوط تمثّل علاقة «يتبع» بين الأجهزة</span>
    </div>
  </section>

  <section id="view-reports" class="view" hidden>
    <div class="viewhead">
      <h2>تقارير التوفر (SLA)</h2>
      <span class="spacer"></span>
      <div class="rangebar" id="rep-ranges">
        <button type="button" data-range="24h" class="active">24 ساعة</button>
        <button type="button" data-range="7d">7 أيام</button>
        <button type="button" data-range="30d">30 يوماً</button>
      </div>
      <a class="btn ghost mini" id="rep-export" href="/api/reports/export?range=24h">تصدير CSV</a>
      <a class="btn ghost mini" id="rep-export-html" href="/api/reports/export?range=24h&format=html" target="_blank" rel="noopener">تقرير PDF/طباعة</a>
      <button type="button" class="btn ghost mini" id="rep-send-now">إرسال الآن</button>
    </div>
    <details class="summary" id="rep-schedule-box" open>
      <summary>جدولة التقرير التلقائي</summary>
      <div class="rowline s-f058322d">
        <label class="checks s-11696618"><input type="checkbox" id="rep-sch-enabled"> تفعيل الجدولة</label>
        <select id="rep-sch-freq"><option value="daily">يومي</option><option value="weekly">أسبوعي</option></select>
        <select id="rep-sch-day">
          <option value="0">الاثنين</option><option value="1">الثلاثاء</option><option value="2">الأربعاء</option>
          <option value="3">الخميس</option><option value="4">الجمعة</option><option value="5">السبت</option><option value="6">الأحد</option>
        </select>
        <input class="s-8573bae3" id="rep-sch-hour" type="number" min="0" max="23" placeholder="ساعة">
        <input class="s-8573bae3" id="rep-sch-minute" type="number" min="0" max="59" placeholder="دقيقة">
        <select id="rep-sch-range"><option value="24h">آخر 24 ساعة</option><option value="7d">آخر 7 أيام</option><option value="30d">آخر 30 يومًا</option></select>
        <button type="button" class="btn primary mini" id="rep-sch-save">حفظ الجدولة</button>
        <span class="hint" id="rep-sch-msg"></span>
      </div>
      <div class="hint s-fe7b4979">عند التفعيل: يرسل Nabd ملخص التقرير عبر القنوات المفعّلة (حسب إعدادات الإشعارات) في الموعد المحدد. الإرسال اليدوي يرسل الآن حسب المدى المختار.</div>
    </details>
    <div class="cards" id="rep-cards"></div>
    <details id="smart-summary" class="summary" open>
      <summary>الملخص الذكي <span class="muted" id="sm-range"></span></summary>
      <div id="sm-body" class="panel s-8a77e5a3">جارٍ حساب الملخص…</div>
    </details>
    <div class="hint s-d9f3b0c9" id="rep-hint">جارٍ حساب التقارير…</div>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الجهاز</th><th>التوفر</th><th>آخر 30 يوماً</th><th>متوسط التأخير</th>
      <th>انقطاعات</th><th>زمن التوقف</th><th>MTTR</th><th>CPU</th><th>الذاكرة</th>
      <th>الذروة (دخول/خروج)</th><th>العينات</th></tr></thead>
      <tbody id="rep-tbody"></tbody>
    </table></div>
  </section>

  <section id="view-alerts" class="view" hidden>
    <div class="viewhead">
      <h2>مركز التنبيهات</h2>
      <span class="hint" id="alert-summary"></span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="alert-refresh">تحديث</button>
      <button type="button" class="btn ghost mini admin-only" id="maint-schedule">جدولة صيانة</button>
      <button type="button" class="btn ghost mini" id="alert-ackall">تأكيد الكل</button>
    </div>
    <div id="alert-list" class="alerts"></div>
    <div class="alert-list-head"><h2 class="s-11696618">وضع الصيانة النشط</h2>
      <span class="hint" id="maint-count"></span></div>
    <div id="maint-list" class="alerts"></div>
    <div class="alert-list-head"><h2 class="s-11696618">نوافذ الصيانة المجدولة</h2>
      <span class="hint" id="maint-plan-count"></span></div>
    <div id="maint-plan-list" class="alerts"></div>
  </section>

  <section id="view-events" class="view" hidden>
    <div class="viewhead">
      <h2>سجل الأحداث</h2>
      <span class="hint" id="ev-hint">آخر الأحداث المسجّلة في قاعدة البيانات</span>
      <span class="spacer"></span>
      <div class="rangebar" id="ev-ranges">
        <button type="button" data-range="24h" class="active">24 ساعة</button>
        <button type="button" data-range="7d">7 أيام</button>
        <button type="button" data-range="30d">30 يوماً</button>
        <button type="button" data-range="all">الكل</button>
      </div>
      <button type="button" class="btn ghost mini" id="ev-refresh">تحديث</button>
      <a class="btn ghost mini" id="ev-export" href="/api/events/export?range=24h">تصدير CSV</a>
    </div>
    <div class="bar">
      <input type="search" id="ev-q" placeholder="بحث بالاسم أو العنوان أو الحدث…" aria-label="بحث في السجل">
      <select id="ev-type" aria-label="نوع الحدث">
        <option value="">كل الأحداث</option>
        <option value="down">سقوط جهاز</option>
        <option value="up">عودة جهاز</option>
        <option value="unreachable">تعذر الوصول</option>
        <option value="new_device">جهاز جديد</option>
        <option value="ip_change">تغيّر عنوان IP</option>
        <option value="port_down">سقوط منفذ</option>
        <option value="high_cpu">ارتفاع CPU</option>
        <option value="high_mem">ارتفاع الذاكرة</option>
        <option value="high_rtt">ارتفاع التأخير</option>
        <option value="reboot">إعادة تشغيل</option>
        <option value="sfp_low">ضعف SFP</option>
        <option value="custom_sensor">مستشعر مخصص</option>
        <option value="maintenance_on">بدء صيانة</option>
        <option value="maintenance_off">انتهاء صيانة</option>
        <option value="new_client">جهاز غير معروف على الواي فاي</option>
      </select>
      <select id="ev-name" aria-label="الجهاز"><option value="">كل الأجهزة</option></select>
      <select id="ev-limit" aria-label="عدد النتائج">
        <option value="100">آخر 100</option>
        <option value="200" selected>آخر 200</option>
        <option value="500">آخر 500</option>
        <option value="1000">آخر 1000</option>
      </select>
      <span id="ev-count" class="muted s-8c5865f3"></span>
    </div>
    <div class="cards" id="ev-cards"></div>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الوقت</th><th>منذ</th><th>الجهاز</th><th>العنوان</th><th>الحدث</th></tr></thead>
      <tbody id="ev-tbody"></tbody>
    </table></div>
  </section>

  <section id="view-health" class="view" hidden>
    <div class="viewhead">
      <h2>صحة النظام</h2>
      <span class="hint">حالة التطبيق وقاعدة البيانات ودورة الفحص وSNMP</span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="health-refresh">تحديث</button>
    </div>
    <div class="cards" id="health-cards"></div>
    <div class="panel s-d2c171b1" id="health-details"></div>
    <h3 class="s-96d03541">مصادر SNMP</h3>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الجهاز</th><th>الحالة</th><th>آخر قراءة</th><th>الخطأ</th></tr></thead>
      <tbody id="health-sources"></tbody>
    </table></div>
  </section>

  <section id="view-audit" class="view" hidden>
    <div class="viewhead">
      <h2>سجل التدقيق</h2>
      <span class="hint">من غيّر الإعدادات، أضاف/حذف جهازاً، عطّل تنبيهاً أو شغّل فحصاً</span>
      <span class="spacer"></span>
      <div class="rangebar" id="au-ranges">
        <button type="button" data-range="24h">24 ساعة</button>
        <button type="button" data-range="7d" class="active">7 أيام</button>
        <button type="button" data-range="30d">30 يوماً</button>
        <button type="button" data-range="all">الكل</button>
      </div>
      <button type="button" class="btn ghost mini" id="au-refresh">تحديث</button>
    </div>
    <div class="bar">
      <input type="search" id="au-q" placeholder="بحث (إجراء/جهاز/عنوان/دور)…" aria-label="بحث في سجل التدقيق">
      <span id="au-count" class="muted s-8c5865f3"></span>
    </div>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الوقت</th><th>الدور</th><th>العنوان</th><th>الإجراء</th><th>الهدف</th><th>التفاصيل</th></tr></thead>
      <tbody id="au-tbody"></tbody>
    </table></div>
  </section>

  <section id="view-db" class="view" hidden>
    <div class="viewhead">
      <h2>قاعدة البيانات والنسخ الاحتياطي</h2>
      <span class="hint">محركان مجانيان بالكامل، ونسخ محلية تماماً بلا أي خدمة مدفوعة</span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="db-refresh">تحديث</button>
      <button type="button" class="btn mini" id="db-backup-now">نسخة الآن</button>
<button type="button" class="btn ghost mini" id="db-restore-test">اختبار استعادة</button>
<button type="button" class="btn ghost mini" id="db-ext-sync">مزامنة خارجية</button>
      <button type="button" class="btn ghost mini" id="db-wd-check">فحص/إصلاح الآن</button>
      <button type="button" class="btn ghost mini" id="db-health-btn">تقرير الصحة</button>
    </div>
    <div class="cards" id="db-status-cards"></div>
    <div class="msg" id="db-msg" hidden></div>
    <pre id="db-health-box" class="health-report" hidden></pre>
    <div class="viewhead s-56f43562">
      <h3 class="s-11696618">نسخ إعدادات الأجهزة (Config Backup)</h3>
      <span class="hint">يحفظ إعدادات الراوتر/السويتش محلياً ويكشف التغييرات (Diff)</span>
      <span class="spacer"></span>
      <button type="button" class="btn mini" id="cfgbk-run">نسخ الإعدادات الآن</button>
      <button type="button" class="btn ghost mini" id="cfgbk-refresh">تحديث</button>
    </div>
    <div id="cfgbk-msg" class="msg" hidden></div>
    <div id="cfgbk-list" class="alerts"></div>

    <div class="viewhead s-56f43562">
      <h3 class="s-11696618">الوكلاء الموزعون (Agents)</h3>
      <span class="hint">مراقبة وكلاء الفروع وحالة الاتصال وآخر نبضة</span>
      <span class="spacer"></span>
      <button type="button" class="btn mini" id="agent-add">＋ إضافة وكيل</button>
      <button type="button" class="btn ghost mini" id="agent-refresh">تحديث</button>
    </div>
    <div id="agent-msg" class="msg" hidden></div>
    <div id="agent-list" class="alerts"></div>

    <div class="viewhead s-56f43562">
      <h3 class="s-11696618">انتهاء SSL/النطاقات</h3>
      <span class="hint">يفحص شهادات HTTPS وتواريخ انتهاء النطاقات ويُنذر قبل الانتهاء</span>
      <span class="spacer"></span>
      <button type="button" class="btn mini" id="expiry-run">فحص الآن</button>
      <button type="button" class="btn ghost mini" id="expiry-refresh">تحديث</button>
    </div>
    <div id="expiry-msg" class="msg" hidden></div>
    <div id="expiry-list" class="alerts"></div>

    <div class="viewhead s-56f43562">
      <h3 class="s-11696618">الإعدادات</h3>
      <span class="hint" id="db-dir-hint"></span>
      <span class="spacer"></span>
      <button type="button" class="btn mini" id="db-save">حفظ</button>
    </div>
    <div class="bar">
      <label>المحرك
        <select id="db-driver">
          <option value="sqlite">SQLite (ملف واحد)</option>
          <option value="postgres">PostgreSQL</option>
        </select>
      </label>
      <label>كل ساعة<input id="db-interval" type="number" min="1" max="720"></label>
      <label>يومي<input id="db-keep-daily" type="number" min="1" max="365"></label>
      <label>أسبوعي<input id="db-keep-weekly" type="number" min="0" max="52"></label>
      <label>شهري<input id="db-keep-monthly" type="number" min="0" max="24"></label>
      <label class="s-97445a8d">مجلد النسخ<input id="db-dir" maxlength="160" placeholder="backups"></label>
      <label><input type="checkbox" id="db-enabled"> تلقائي</label>
    </div>
    <div id="db-pg" class="bar" hidden>
      <label>المضيف<input id="db-host" maxlength="120"></label>
      <label>المنفذ<input id="db-port" type="number" min="1" max="65535"></label>
      <label>القاعدة<input id="db-name" maxlength="64"></label>
      <label>المستخدم<input id="db-user" maxlength="64"></label>
      <label>كلمة المرور<input id="db-password" type="password" maxlength="128" autocomplete="new-password"></label>
      <label class="s-97445a8d">مسار bin<input id="db-bin" maxlength="200" placeholder="C:/.../bin"></label>
      <label class="s-97445a8d">مجلد البيانات<input id="db-data-dir" maxlength="200" placeholder="اختياري — يُكتشف تلقائياً"></label>
      <label><input type="checkbox" id="db-watchdog"> مراقبة تلقائية</label>
      <label>الفحص (ث)<input id="db-wd-sec" type="number" min="5" max="600"></label>
      <label>الاتصالات المجمّعة<input id="db-pool-size" type="number" min="1" max="64" title="تقليل عدد عمليات PostgreSQL الخلفية يخفف أخطاء الذاكرة المشتركة"></label>
      <span class="hint" id="db-wd-hint"></span>
    </div>
    <div class="viewhead s-56f43562">
      <h3 class="s-11696618">النسخ المتاحة</h3>
      <span class="hint" id="db-count"></span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="db-migrate">استيراد من SQLite</button>
    </div>
    <div class="scroll"><table class="stack">
      <thead><tr><th>الوقت</th><th>السبب</th><th>الحجم</th><th>التحقق</th><th>إجراءات</th></tr></thead>
      <tbody id="db-tbody"></tbody>
    </table></div>
  </section>

  <div class="foot">نبض نسخة <span id="ver">2.6</span> · تحديث تلقائي كل <span id="intv">5</span> ثوانٍ</div>

  <section id="view-apm" class="view" hidden>
    <div class="viewhead">
      <h2>APM / OpenTelemetry</h2>
      <span class="hint">استقبال وعرض traces / metrics / logs (OTLP HTTP JSON) محليًا</span>
      <span class="spacer"></span>
      <button type="button" class="btn ghost mini" id="apm-refresh">تحديث</button>
    </div>
    <div class="rowline s-38fdbfa9">
      <input class="s-bec7b1d5" id="apm-q" placeholder="بحث (service/host/device/trace/name...)">
      <select id="apm-service"><option value="">كل الخدمات</option></select>
      <select id="apm-kind"><option value="">كل الأنواع</option><option value="error">Errors/Logs error</option></select>
      <span class="hint" id="apm-meta"></span>
    </div>
    <div class="cards" id="apm-cards"></div>
    <div class="grid2 s-d2c171b1">
      <div class="card"><h3 class="s-d462248a">Recent Traces</h3><div id="apm-traces" class="alerts"></div></div>
      <div class="card"><h3 class="s-d462248a">Recent Logs</h3><div id="apm-logs" class="alerts"></div></div>
    </div>
    <div class="card s-d2c171b1"><h3 class="s-d462248a">Recent Metrics</h3><div id="apm-metrics" class="alerts"></div></div>
    <div class="hint s-8a77e5a3">Endpoints: <code>/api/otel/v1/traces</code> ، <code>/api/otel/v1/metrics</code> ، <code>/api/otel/v1/logs</code> · <span id="apm-limits"></span></div>
    <div class="card s-d2c171b1">
      <div class="s-34136d3c">
        <h3 class="s-11696618">CEP / Event Correlation</h3>
        <button type="button" class="btn ghost mini" id="cep-refresh">تحديث</button>
      </div>
      <div class="hint">تقليل الضوضاء (dedup/suppress) + ربط الأحداث + تحليل سبب جذري بسيط</div>
      <div id="cep-cards" class="cards s-8a77e5a3"></div>
      <div id="cep-situations" class="alerts s-8a77e5a3"></div>
    </div>
  </section>
  <section id="view-noc" class="view" hidden>
    <div class="noc-head">
      <div>
        <div class="noc-kicker">NABD NOC</div>
        <h2 class="noc-title">شاشة غرفة العمليات</h2>
        <div class="hint" id="noc-updated">—</div>
      </div>
      <div class="noc-actions">
        <button type="button" class="btn ghost mini" id="noc-sound">🔔 الصوت</button>
        <button type="button" class="btn ghost mini" id="noc-exit">خروج من وضع NOC</button>
      </div>
    </div>
    <div class="noc-grid" id="noc-cards"></div>
    <div class="noc-layout">
      <div class="panel noc-panel">
        <div class="panel-head"><h3>الأجهزة المتأثرة الآن (انقطاع / بطء)</h3><span class="hint" id="noc-problems-count"></span></div>
        <div id="noc-problems" class="alerts"></div>
      </div>
      <div class="panel noc-panel">
        <div class="panel-head"><h3>خريطة الأعطال الحية</h3><span class="hint">الأجهزة ذات مشكلة حسب المجموعة</span></div>
        <div id="noc-map" class="noc-map"></div>
      </div>
    </div>
  </section>

  </main>
  <nav id="bottomnav" class="bottomnav" aria-label="التنقل السريع">
    <button type="button" data-view="devices" class="active"><svg class="i" aria-hidden="true"><use href="#i-devices"/></svg><span>الأجهزة</span></button>
    <button type="button" data-view="incidents"><svg class="i" aria-hidden="true"><use href="#i-incidents"/></svg><span>الانقطاعات</span></button>
    <button type="button" data-view="alerts"><svg class="i" aria-hidden="true"><use href="#i-alerts"/></svg><span>التنبيهات</span></button>
    <button type="button" data-view="map"><svg class="i" aria-hidden="true"><use href="#i-map"/></svg><span>الخريطة</span></button>
    <button type="button" data-action="settings" id="bottomnav-settings"><svg class="i" aria-hidden="true"><use href="#i-settings"/></svg><span>الإعدادات</span></button>
  </nav>
  </div>
</div>

<dialog id="dlg" class="modal" aria-labelledby="dtitle">
  <form id="df">
    <h3 id="dtitle">إضافة جهاز</h3>
    <div id="derr" class="err" hidden></div>
    <label>اسم الجهاز<input id="f-name" required maxlength="64" autocomplete="off"></label>
    <label>عنوان IP<input id="f-ip" required inputmode="numeric" maxlength="15" placeholder="192.168.1.10" autocomplete="off"></label>
    <label>النوع<span class="combo" id="combo-kind">
      <svg class="i combo-ico" aria-hidden="true"><use href="#i-devices"/></svg>
      <input id="f-kind" maxlength="32" autocomplete="off" spellcheck="false" placeholder="اختر النوع أو اكتبه…" role="combobox" aria-expanded="false" aria-controls="menu-kind" aria-autocomplete="list">
      <span class="combo-caret" aria-hidden="true"><svg class="i"><use href="#i-chevron"/></svg></span>
      <span class="combo-menu" id="menu-kind" role="listbox" aria-label="أنواع الأجهزة" hidden></span>
    </span></label>
    <label>المجموعة<span class="combo" id="combo-group">
      <svg class="i combo-ico" aria-hidden="true"><use href="#i-net"/></svg>
      <input id="f-group" maxlength="64" autocomplete="off" spellcheck="false" placeholder="اختر المجموعة أو اكتبها…" role="combobox" aria-expanded="false" aria-controls="menu-group" aria-autocomplete="list">
      <span class="combo-caret" aria-hidden="true"><svg class="i"><use href="#i-chevron"/></svg></span>
      <span class="combo-menu" id="menu-group" role="listbox" aria-label="مجموعات الأجهزة" hidden></span>
    </span></label>
    <label>يتبع جهازاً (اختياري)<input id="f-parent" list="dl-parents" maxlength="64"></label>
    <div class="grid2">
      <label>مراقبة SNMP
        <select id="f-snmp">
          <option value="auto">تلقائي (حسب النوع)</option>
          <option value="on">مفعّلة دائماً</option>
          <option value="off">متوقفة</option>
        </select>
      </label>
      <label>نوع SNMP
        <select id="f-profile">
          <option value="auto">اكتشاف تلقائي</option>
          <option value="mikrotik">MikroTik / RouterOS</option>
          <option value="ubiquiti">Ubiquiti / AirMAX</option>
          <option value="generic">عام (IF-MIB)</option>
        </select>
      </label>
    </div>
    <label>مجتمع SNMP خاص بهذا الجهاز (اختياري)<input id="f-community" maxlength="64" autocomplete="off" placeholder="اتركه فارغاً لاستخدام المجتمع العام"></label>
    <label>منفذ الجهاز على الأب (لتشخيص أدق، مثل ether3)<input id="f-parent-port" maxlength="64" autocomplete="off" placeholder="اختياري"></label>
    <label>الوكيل/الفرع (Agent) — اختياري لمراقبة الفروع البعيدة<input id="f-agent" maxlength="64" autocomplete="off" placeholder="مثال: branch-1"></label>
    <label>عنوان MAC (مطلوب لـ Wake-on-LAN / التعريف)<input id="f-mac" maxlength="32" autocomplete="off" placeholder="AA:BB:CC:DD:EE:FF"></label>
    <div id="f-community-clear-row" hidden><div class="checks"><label><input id="f-community-clear" type="checkbox"> حذف المجتمع الخاص واستخدام العام</label></div></div>
    <details id="f-linkmeta-box">
      <summary>موقع/معلومات الرابط (Tower/Dish/Starlink - اختياري)</summary>
      <div class="grid2">
        <label>الموقع/البرج<input id="f-site" maxlength="80" autocomplete="off" placeholder="مثال: برج الشمال"></label>
        <label>الموقع النصي<input id="f-location" maxlength="120" autocomplete="off" placeholder="مدينة/منطقة"></label>
        <label>GPS<input id="f-gps" maxlength="64" autocomplete="off" placeholder="lat,lon"></label>
        <label>المزوّد<input id="f-provider" maxlength="80" autocomplete="off" placeholder="Starlink / MikroTik / UBNT"></label>
        <label>الموديل<input id="f-model" maxlength="80" autocomplete="off" placeholder="Dish / Radio model"></label>
        <label>الطرف المقابل (Peer)<input id="f-peer" maxlength="80" autocomplete="off" placeholder="اسم/عنوان الطرف الآخر"></label>
        <label>التردد/النطاق<input id="f-band" maxlength="40" autocomplete="off" placeholder="5GHz / Ku / ..."></label>
      </div>
      <div class="hint">حقول اختيارية تساعد في إدارة الأبراج والروابط وStarlink.</div>
    </details>
    <details id="f-limits-box">
      <summary>عتبات التنبيه لهذا الجهاز (اختياري)</summary>
      <div class="grid2">
        <label>حد CPU (%)<input id="f-cpu-warn" type="number" min="1" max="100" placeholder="افتراضي"></label>
        <label>حد الذاكرة (%)<input id="f-mem-warn" type="number" min="1" max="100" placeholder="افتراضي"></label>
        <label>حد التأخير (ms)<input id="f-rtt-warn" type="number" min="1" max="600000" placeholder="افتراضي"></label>
        <label>حد ضعف SFP (dBm)<input id="f-sfp-min" type="number" min="-60" max="10" step="0.5" placeholder="افتراضي"></label>
      </div>
      <div class="hint">اترك أي حقل فارغاً لاستخدام الحد العام من الإعدادات.</div>
    </details>
    <details id="f-sensors-box">
      <summary>مستشعرات SNMP مخصصة (حتى 16 مستشعراً)</summary>
      <div id="f-sensors"></div>
      <div class="modal-actions">
        <button type="button" class="btn mini" id="f-sensor-add">إضافة مستشعر</button>
      </div>
      <div class="hint">اكتب OID كاملاً مثل 1.3.6.1.4.1.14988.1.1.3.10.0. حدّدا التحذير والخطر بالوحدة بعد الضرب في معامل Scale، وفعّل «قيمة منخفضة خطرة» لدرجات الحرارة السالبة أو قوة الإشارة.</div>
    </details>
    <datalist id="dl-parents"></datalist>
    <div class="modal-actions">
      <button type="submit" class="btn primary">حفظ</button>
      <button type="button" class="btn ghost" id="dcancel">إلغاء</button>
    </div>
  </form>
</dialog>

<dialog id="settings" class="modal wide" aria-labelledby="stitle">
  <form id="settings-form">
    <h3 id="stitle">الإعدادات والإشعارات</h3>
    <input id="s-search" type="search" placeholder="ابحث في الإعدادات… (مثال: تيليجرام، كلمة مرور، SNMP)" aria-label="بحث في الإعدادات">
    <div id="s-jump" class="s-jump"></div>
    <div id="s-noresults" class="hint" hidden>لا توجد إعدادات مطابقة لبحثك.</div>
    <div id="s-msg" class="msg" hidden></div>

    <div class="sect license-box">
      <h4>ترخيص Nabd</h4>
      <div id="license-status" class="msg">جارٍ التحقق من حالة الترخيص…</div>
      <div id="license-details" class="detail-grid" hidden>
        <dt>العميل</dt><dd id="license-customer">—</dd>
        <dt>الخطة</dt><dd id="license-plan">—</dd>
        <dt>ينتهي في</dt><dd id="license-expires">—</dd>
        <dt>حد الأجهزة</dt><dd id="license-limit">—</dd>
      </div>
      <div class="hint">يعمل الترخيص محليًا دون اتصال دائم. يضبطه مسؤول النظام عبر متغيرات البيئة الآمنة.</div>
    </div>

    <div class="sect">
      <h4>المراقبة</h4>
      <div class="grid2">
        <label>فحص كل كم ثانية<input id="s-interval" type="number" min="2" max="3600"></label>
        <label>حد الفشل قبل اعتبار الجهاز متوقفاً<input id="s-thresh" type="number" min="1" max="50"></label>
        <label>عدد الفحوصات المتوازية<input id="s-workers" type="number" min="1" max="512"></label>
        <label>مهلة الفحص الواحد (ثانية)<input id="s-timeout" type="number" min="0.5" max="30" step="0.5"></label>
        <label>الاحتفاظ بالأحداث (أيام)<input id="s-retention" type="number" min="1" max="3650"></label>
        <label>ساعة التقرير اليومي (0-23، فارغ = إلغاء)<input id="s-heartbeat" type="number" min="0" max="23" placeholder="8"></label>
        <label>لغة الخادم والتنبيهات<select id="s-language"><option value="ar">العربية</option><option value="en">English</option></select></label>
        <label>تحديث اللوحة كل كم ثانية<input id="s-live" type="number" min="2" max="120"></label>
      </div>
    </div>

    <div class="sect">
      <h4>إشعارات البوت</h4>
      <div class="checks">
        <label><input type="checkbox" id="n-device_down"> سقوط جهاز</label>
        <label><input type="checkbox" id="n-device_up"> رجوع جهاز</label>
        <label><input type="checkbox" id="n-internet"> انقطاع/عودة الإنترنت</label>
        <label><input type="checkbox" id="n-new_device"> جهاز جديد مكتشف</label>
        <label><input type="checkbox" id="n-daily_report"> التقرير اليومي</label>
        <label><input type="checkbox" id="n-port_down"> سقوط منفذ</label>
        <label><input type="checkbox" id="n-high_cpu"> ارتفاع CPU</label>
        <label><input type="checkbox" id="n-high_mem"> ارتفاع الذاكرة</label>
        <label><input type="checkbox" id="n-high_rtt"> ارتفاع التأخير</label>
        <label><input type="checkbox" id="n-sfp_low"> ضعف إشارة SFP</label>
        <label><input type="checkbox" id="n-custom_sensor"> مستشعر مخصص</label>
        <label><input type="checkbox" id="n-new_client"> جهاز غير معروف على الواي فاي</label>
      </div>
      <div class="hint">تُطبَّق الاختيارات فوراً على كل الإشعارات القادمة.</div>
    </div>

    <div class="sect">
      <h4>تيليجرام</h4>
      <label>توكن البوت<input id="s-token" type="password" autocomplete="off" placeholder="اتركه فارغاً للإبقاء على التوكن الحالي"></label>
      <div id="s-token-hint" class="hint"></div>
      <label>chat_id (واحد أو أكثر، مفصولة بفاصلة)<input id="s-chats" autocomplete="off" placeholder="مثال: 123456789"></label>
      <div class="modal-actions">
        <button type="button" class="btn" id="tg-test">إرسال رسالة تجريبية</button>
        <button type="button" class="btn ghost" id="tg-chats">جلب chat_id من رسائل البوت</button>
      </div>
      <div id="tg-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>إشعارات المتصفح والجوال (Web Push)</h4>
      <div class="hint">تصل التنبيهات إلى هذا الجهاز مباشرة حتى لو أُغلقت اللوحة، دون تيليجرام. يتطلب HTTPS أو localhost.</div>
      <div class="modal-actions">
        <button type="button" class="btn" id="push-enable">تفعيل على هذا الجهاز</button>
        <button type="button" class="btn ghost" id="push-test">إرسال اختبار</button>
        <button type="button" class="btn ghost" id="push-disable">إيقاف على هذا الجهاز</button>
      </div>
      <div id="push-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>حسابات المستخدمين</h4>
      <div class="hint">حسابات بأسماء حقيقية وكلمة مرور خاصة لكل شخص، بدل كلمة مرور دور مشتركة. تفضيلات اللغة والثيم تتبع الحساب.</div>
      <div id="users-list" class="hint"></div>
      <div class="grid2">
        <label>اسم المستخدم<input id="user-name" autocomplete="off"></label>
        <label>كلمة المرور<input id="user-pass" type="password" autocomplete="new-password"></label>
        <label>الدور<select id="user-role">
          <option value="admin">مدير</option>
          <option value="operator">مشغّل</option>
          <option value="viewer">مشاهد</option>
        </select></label>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn" id="user-add">إضافة مستخدم</button>
        <button type="button" class="btn ghost" id="passkey-add">🔑 تسجيل مفتاح مرور لحسابي</button>
      </div>
      <div id="users-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>حول والتحديثات</h4>
      <div class="hint" id="about-version">الإصدار الحالي: …</div>
      <div class="modal-actions">
        <button type="button" class="btn" id="update-check">فحص التحديثات</button>
        <a class="btn ghost" href="/api/docs" target="_blank" rel="noopener">توثيق API</a>
      </div>
      <div id="update-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>فحص الشبكة</h4>
      <label>نطاقات الفحص (CIDR أو بادئة /24 مثل 172.25.10.0/24, 192.168.1 — فارغ = شبكات هذا الجهاز تلقائياً)
        <input id="s-scan-subnets" placeholder="172.25.10.0/24, 192.168.1.0/24"></label>
      <div id="s-scan-hint" class="hint"></div>
      <label>إعادة الفحص تلقائياً كل كم دقيقة (0 = يدوي فقط)
        <input id="s-scan-auto" type="number" min="0" max="10080"></label>
    </div>

    <div class="sect">
      <h4>الاكتشاف من راوتر مايكروتك (اختياري)</h4>
      <div class="grid2">
        <label>عنوان الراوتر<input id="s-disc-host" placeholder="192.168.1.1" autocomplete="off"></label>
        <label>مستخدم القراءة فقط<input id="s-disc-user" autocomplete="off"></label>
        <label>كلمة مرور المستخدم<input id="s-disc-pass" type="password" autocomplete="off" placeholder="اتركها فارغة للإبقاء"></label>
        <label>منفذ API<input id="s-disc-port" type="number" min="1" max="65535"></label>
        <label>إعادة الاكتشاف كل كم دقيقة (0 = إيقاف)<input id="s-disc-auto" type="number" min="0" max="10080"></label>
      </div>
      <div class="hint">ينشئ الأجهزة المكتشفة تلقائياً في المراقبة. يمكنك أيضاً الاكتشاف يدوياً من زر «الشبكة».</div>
    </div>

    <div class="sect">
      <h4>SNMP — السويتشات والمنافذ واللاسلكي</h4>
      <label class="checks s-76169358">
        <span class="s-b88d1817">
          <input type="checkbox" id="s-snmp-on"> تشغيل مراقبة SNMP الدورية
        </span>
      </label>
      <div class="grid2">
        <label>مجتمع SNMP (community)<input id="s-snmp-community" autocomplete="off" placeholder="محفوظ — اكتب قيمة جديدة لتغييره"></label>
        <label>منفذ SNMP<input id="s-snmp-port" type="number" min="1" max="65535"></label>
        <label>فترة الاستعلام (ثانية)<input id="s-snmp-poll" type="number" min="10" max="3600"></label>
        <label>المهلة (ثانية)<input id="s-snmp-timeout" type="number" min="0.2" max="15" step="0.1"></label>
        <label>عدد المحاولات<input id="s-snmp-retries" type="number" min="0" max="5"></label>
        <label>حد تنبيه CPU (%)<input id="s-snmp-cpu" type="number" min="1" max="100"></label>
        <label>حد تنبيه الذاكرة (%)<input id="s-snmp-mem" type="number" min="1" max="100"></label>
        <label>حد تنبيه التأخير (ms)<input id="s-snmp-rtt" type="number" min="1" max="600000" step="1"></label>
        <label>حد ضعف SFP (dBm)<input id="s-snmp-sfp" type="number" min="-60" max="10" step="0.5"></label>
        <label>نقاط رسم الحركة<input id="s-snmp-history" type="number" min="10" max="1440"></label>
        <label>تبريد التنبيه (دقيقة)<input id="s-snmp-cooldown" type="number" min="0" max="1440"></label>
      </div>
      <div class="hint" id="s-snmp-hint"></div>

      <details class="s-8a77e5a3">
        <summary>عتبات افتراضية حسب نوع الجهاز (قوالب)</summary>
        <div class="hint">تُطبَّق تلقائيًا على الأجهزة التي لا تملك عتبات مخصصة. اترك الحقل فارغًا لاستخدام الافتراضي.</div>
        <div class="grid2 s-8a77e5a3">
          <label>سيرفر CPU%<input id="tpl-server-cpu" type="number" min="1" max="100"></label>
          <label>سيرفر RAM%<input id="tpl-server-mem" type="number" min="1" max="100"></label>
          <label>سويتش CPU%<input id="tpl-switch-cpu" type="number" min="1" max="100"></label>
          <label>سويتش RAM%<input id="tpl-switch-mem" type="number" min="1" max="100"></label>
          <label>راوتر CPU%<input id="tpl-router-cpu" type="number" min="1" max="100"></label>
          <label>راوتر RAM%<input id="tpl-router-mem" type="number" min="1" max="100"></label>
          <label>AP CPU%<input id="tpl-ap-cpu" type="number" min="1" max="100"></label>
          <label>AP RAM%<input id="tpl-ap-mem" type="number" min="1" max="100"></label>
        </div>
        <div class="grid2 s-fe7b4979">
          <label>سيرفر RTT (ms)<input id="tpl-server-rtt" type="number" min="1" max="600000"></label>
          <label>سيرفر SFP min (dBm)<input id="tpl-server-sfp" type="number" min="-60" max="10" step="0.5"></label>
        </div>
      </details>
      <div class="modal-actions">
        <input class="s-55585d51" id="s-snmp-test-ip" placeholder="عنوان IP لاختبار سريع (اختياري)" autocomplete="off">
        <button type="button" class="btn" id="snmp-test">اختبار SNMP</button>
        <button type="button" class="btn ghost" id="snmp-poll">⟳ استعلام كل الأجهزة الآن</button>
      </div>
      <div id="snmp-msg" class="msg" hidden></div>
      <div class="hint">يفتح SNMP على الأجهزة: MikroTik → IP → SNMP، ثم فعّل وحدّد community. للقراءة فقط أنشئ مجتمعاً منفصلاً.</div>
    </div>

    <div class="sect">
      <h4>السجل التاريخي والتقارير (SLA)</h4>
      <label class="checks s-76169358">
        <span class="s-b88d1817">
          <input type="checkbox" id="m-enabled"> حفظ القياسات في قاعدة البيانات
        </span>
      </label>
      <div class="grid2">
        <label>فترة العينة (ثانية)<input id="m-seconds" type="number" min="10" max="86400"></label>
        <label>الاحتفاظ بالتفاصيل (أيام)<input id="m-days" type="number" min="1" max="3650"></label>
        <label>الاحتفاظ بالمتوسطات الساعية (أيام)<input id="m-rollup-days" type="number" min="1" max="3650"></label>
      </div>
      <label class="checks s-76169358">
        <span class="s-b88d1817">
          <input type="checkbox" id="m-rollup"> ضغط القديم إلى متوسطات بالساعة
        </span>
      </label>
      <div class="hint">تُحفظ نقطة لكل جهاز (ping + SNMP). مع التفعيل تُبقى التفاصيل ٧ أيام كحد أقصى، وتُحفظ المتوسطات الساعية أطول لتقارير ٣٠/٩٠ يوماً.</div>
    </div>

    <div class="sect">
      <h4>البريد الإلكتروني (SMTP)</h4>
      <label class="checks s-76169358">
        <span class="s-b88d1817">
          <input type="checkbox" id="e-enabled"> إرسال الإشعارات بالبريد
        </span>
      </label>
      <div class="grid2">
        <label>خادم SMTP<input id="e-host" placeholder="smtp.example.com" autocomplete="off"></label>
        <label>المنفذ<input id="e-port" type="number" min="1" max="65535"></label>
        <label>المستخدم<input id="e-user" autocomplete="off"></label>
        <label>كلمة المرور<input id="e-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للإبقاء"></label>
        <label>بريد المرسل (from)<input id="e-from" placeholder="nabd@example.com" autocomplete="off"></label>
        <label>بريد المستلمين (مفصول بفاصلة)<input id="e-to" placeholder="admin@example.com" autocomplete="off"></label>
      </div>
      <div class="checks">
        <label><input type="checkbox" id="e-tls"> STARTTLS (منفذ 587 عادة)</label>
        <label><input type="checkbox" id="e-ssl"> SSL مباشر (منفذ 465 عادة)</label>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn" id="email-test">إرسال بريد تجريبي</button>
      </div>
      <div id="email-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>Webhook — إشعارات JSON</h4>
      <label class="checks s-76169358">
        <span class="s-b88d1817">
          <input type="checkbox" id="w-enabled"> إرسال الإشعارات إلى Webhook
        </span>
      </label>
      <label>رابط الاستقبال<input id="w-url" type="url" placeholder="https://hooks.example.com/nabd" autocomplete="off"></label>
      <label>Slack Incoming Webhook (اختياري)<input id="w-slack" type="url" placeholder="https://hooks.slack.com/services/…" autocomplete="off"></label>
      <label>Microsoft Teams Webhook (اختياري)<input id="w-teams" type="url" placeholder="https://outlook.office.com/webhook/…" autocomplete="off"></label>
      <label>واتساب — رابط بوابة أو CallMeBot مع {text} (اختياري)<input id="w-whatsapp" type="url" placeholder="https://api.callmebot.com/whatsapp.php?phone=…&apikey=…&text={text}" autocomplete="off"></label>
      <label>مفتاح التوقيع السري (اختياري)<input id="w-secret" type="password" autocomplete="new-password" placeholder="اتركه فارغاً للإبقاء"></label>
      <label class="checks s-2214ab91">
        <input type="checkbox" id="w-clear-secret"> إزالة المفتاح الحالي
      </label>
      <label>الأنواع المرسلة — اختر واحدة أو أكثر (بدون اختيار = كل الأنواع)
        <select id="w-kinds" multiple size="5">
          <option value="device_down">سقوط جهاز</option>
          <option value="device_up">عودة جهاز</option>
          <option value="internet">انقطاع/عودة الإنترنت</option>
          <option value="new_device">جهاز جديد</option>
          <option value="daily_report">التقرير اليومي</option>
          <option value="port_down">سقوط منفذ</option>
          <option value="high_cpu">ارتفاع CPU</option>
          <option value="high_mem">ارتفاع الذاكرة</option>
          <option value="high_rtt">ارتفاع التأخير</option>
          <option value="sfp_low">ضعف إشارة SFP</option>
          <option value="custom_sensor">مستشعر مخصص</option>
        </select>
      </label>
      <div class="hint">يُرسل الطلب JSON مع ترويسات X-Nabd-Event وX-Nabd-Signature (HMAC-SHA256 عند وجود مفتاح سري). يعمل مع تيليجرام والبريد معاً.</div>
      <div class="modal-actions">
        <button type="button" class="btn" id="w-test">إرسال إشعار تجريبي</button>
        <button type="button" class="btn" id="wa-test">اختبار واتساب</button>
      </div>
      <div id="w-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>إجراءات الإشعارات (Actions / Steps / Media)</h4>
      <div class="hint">محرر بسيط: اختر الشرط (نوع الحدث) والوسائط والتأخير. اتركها فارغة للسلوك الافتراضي.</div>
      <div class="s-8a77e5a3" id="notif-actions-builder"></div>
      <div class="modal-actions">
        <button type="button" class="btn ghost mini" id="notif-action-add">+ إضافة إجراء</button>
        <button type="button" class="btn ghost mini" id="notif-actions-example">مثال</button>
        <button type="button" class="btn ghost mini" id="notif-actions-clear">مسح</button>
      </div>
      <div class="card s-8a77e5a3">
        <h4 class="s-ad7f18b1">معاينة</h4>
        <div id="notif-actions-list" class="alerts"></div>
      </div>
      <details class="s-8a77e5a3">
        <summary>JSON متقدم (اختياري)</summary>
        <label class="s-8a77e5a3">إجراءات JSON
          <textarea class="s-ca97ee00" id="notif-actions-json" rows="8" placeholder='[{"name":"Escalate down","enabled":true,"kinds":["device_down"],"steps":[{"delay_minutes":0,"media":["telegram","email"]},{"delay_minutes":10,"media":["telegram","sms"]}]}]'></textarea>
        </label>
      </details>
      <div id="notif-actions-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>اللوحة</h4>
      <div class="accent-row"><span>لون الواجهة</span>
        <button type="button" class="accent-dot" data-accent="" title="أزرق" aria-label="أزرق"></button>
        <button type="button" class="accent-dot" data-accent="teal" title="تركوازي" aria-label="تركوازي"></button>
        <button type="button" class="accent-dot" data-accent="violet" title="بنفسجي" aria-label="بنفسجي"></button>
        <button type="button" class="accent-dot" data-accent="amber" title="كهرماني" aria-label="كهرماني"></button>
        <button type="button" class="accent-dot" data-accent="rose" title="وردي" aria-label="وردي"></button>
      </div>
      <div class="grid2">
        <label>كلمة مرور جديدة (فارغة = بدون تغيير)<input id="s-dash-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للإبقاء"></label>
        <label>كلمة مرور المشاهد (يرى ولا يعدّل)<input id="s-viewer-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للإبقاء"></label>
        <label>كلمة مرور المشغّل (عمليات دون إعدادات/نسخ)<input id="s-oper-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للإبقاء"></label>
        <label>منفذ اللوحة (يتطلب إعادة تشغيل)<input id="s-dash-port" type="number" min="1" max="65535"></label>
        <label>محاولات الدخول قبل الحظر<input id="s-auth-fails" type="number" min="3" max="20" title="بعد تكرار المحاولات الفاشلة من نفس العنوان يُحظر مؤقتاً"></label>
        <label>مدة الحظر (ثانية)<input id="s-auth-block" type="number" min="30" max="86400"></label>
      </div>
      <label class="checks s-2214ab91">
        <input type="checkbox" id="s-dash-clear"> إزالة كلمة المرور الحالية (غير مستحسن)
      </label>
      <label class="checks s-2214ab91">
        <input type="checkbox" id="s-viewer-clear"> إلغاء حساب المشاهد
      </label>
      <label class="checks s-2214ab91">
        <input type="checkbox" id="s-oper-clear"> إلغاء حساب المشغّل
      </label>
    </div>

    <div class="sect">
      <h4>التحقق بخطوتين (MFA)</h4>
      <div id="mfa-box" class="hint">جارٍ الفحص…</div>
      <div class="grid2" id="mfa-pending" hidden>
        <label>المفتاح (أضفه إلى تطبيق المصادقة)<input id="mfa-secret" readonly></label>
        <label>رمز التحقق (6 أرقام)<input id="mfa-code" inputmode="numeric" maxlength="6" placeholder="123456"></label>
      </div>
      <div class="bar">
        <button type="button" class="btn mini" id="mfa-enroll">تفعيل</button>
        <button type="button" class="btn mini" id="mfa-confirm" hidden>تأكيد الرمز</button>
        <button type="button" class="btn mini ghost" id="mfa-disable" hidden>إيقاف (يتطلب رمزاً)</button>
      </div>
      <div id="mfa-msg" class="msg" hidden></div>
    </div>

    <div class="sect">
      <h4>رموز API (للتكاملات بدل مشاركة كلمة المرور)</h4>
      <div class="grid2">
        <label>الاسم<input id="tok-name" maxlength="64" placeholder="مثل: grafana"></label>
        <label>الدور<select id="tok-role">
          <option value="viewer">مشاهد</option>
          <option value="operator">مشغّل</option>
          <option value="admin">مدير</option>
        </select></label>
        <label>الصلاحية (أيام، 0 = بلا انتهاء)<input id="tok-days" type="number" min="0" value="90"></label>
      </div>
      <div class="bar"><button type="button" class="btn mini" id="tok-create">إنشاء رمز</button></div>
      <div id="tok-new" class="hint" hidden></div>
      <div class="scroll"><table class="stack">
        <thead><tr><th>الاسم</th><th>الدور</th><th>أُنشئ</th><th>آخر استعمال</th><th>ينتهي</th><th></th></tr></thead>
        <tbody id="tok-tbody"></tbody>
      </table></div>
      <div id="tok-msg" class="msg" hidden></div>
    </div>

    <div class="modal-actions">
      <button type="submit" class="btn primary">حفظ الإعدادات</button>
      <button type="button" class="btn ghost" id="s-cancel">إغلاق</button>
      <span class="hint s-8c5865f3">تُحفظ في config.yaml وتُطبَّق دون إعادة تشغيل (عدا المنفذ).</span>
    </div>
  </form>
</dialog>

<dialog id="network" class="modal wide" aria-labelledby="ntitle">
  <form id="network-form">
    <h3 id="ntitle">فحص الشبكة والاكتشاف</h3>
    <div id="scan-msg" class="msg" hidden></div>
    <div class="scan-head">
      <button type="button" class="btn primary" id="scan-start">بدء فحص الشبكة</button>
      <button type="button" class="btn" id="scan-discover">اكتشاف من الراوتر</button>
      <label class="hint s-f48f64eb">
        <input type="checkbox" id="scan-new-only"> أجهزة مكتشفة غير مضافة فقط
      </label>
      <span id="scan-status" class="hint"></span>
    </div>
    <div class="scan-progress"><i id="scan-fill"></i></div>
    <div class="scan-wrap"><table>
      <thead><tr><th><input type="checkbox" id="scan-all" aria-label="تحديد الكل"></th>
      <th>العنوان</th><th>الاسم</th><th>النوع</th><th>MAC / الدليل</th><th>المجموعة</th><th>التأخير</th><th>المنافذ</th><th>الحالة</th></tr></thead>
      <tbody id="scan-tbody"></tbody>
    </table></div>
    <div class="hint" id="scan-summary">لم يبدأ الفحص بعد.</div>
    <div class="modal-actions">
      <button type="button" class="btn primary" id="scan-addsel">إضافة المحدد للمراقبة</button>
      <button type="button" class="btn ghost" id="scan-addall">إضافة كل الجديد</button>
      <button type="button" class="btn ghost s-8c5865f3" id="scan-close">إغلاق</button>
    </div>
  </form>
</dialog>

<dialog id="cl-name" class="modal" aria-labelledby="cl-name-title">
  <form method="dialog" id="cl-name-form">
    <h3 id="cl-name-title">تسمية الجهاز</h3>
    <div id="cl-name-mac" class="muted"></div>
    <label>الاسم<input id="cl-name-input" maxlength="64" placeholder="مثل: هاتف سامي"></label>
    <div id="cl-name-err" class="err" hidden></div>
    <div class="modal-actions">
      <button type="submit" class="btn primary">حفظ كجهاز معروف</button>
      <button type="button" class="btn ghost" id="cl-name-cancel">إلغاء</button>
    </div>
  </form>
</dialog>
<dialog id="svcq-templates-modal" class="modal" aria-labelledby="svcqtpl-title">
  <form method="dialog">
    <h3 id="svcqtpl-title">قوالب جاهزة لفحص الخدمات</h3>
    <p class="hint">انسخ القالب إلى <code>config.yaml</code> ضمن <code>service_quality:</code> ثم عدّل القيم. (فحص محلي/إعداد فقط)</p>
    <div class="grid2 s-f3d7ce77">
      <div class="card"><h4>HTTP</h4><pre class="mono s-a1757b4e">http_targets:
  - name: "بوابة داخلية"
    url: "https://intranet.local/health"</pre></div>
      <div class="card"><h4>TCP</h4><pre class="mono s-a1757b4e">tcp_targets:
  - name: "DNS"
    host: "1.1.1.1"
    port: 53</pre></div>
      <div class="card"><h4>SMTP</h4><pre class="mono s-a1757b4e">smtp_targets:
  - name: "Mail Gateway"
    host: "mail.local"
    port: 25
    use_tls: false</pre></div>
      <div class="card"><h4>DB (Redis/Postgres/MySQL)</h4><pre class="mono s-a1757b4e">redis_targets:
  - name: "Redis"
    host: "127.0.0.1"
    port: 6379
postgres_targets:
  - name: "Postgres"
    host: "127.0.0.1"
    port: 5432
mysql_targets:
  - name: "MySQL"
    host: "127.0.0.1"
    port: 3306</pre></div>
      <div class="card"><h4>Starlink / Gateway (Ping+HTTP)</h4><pre class="mono s-a1757b4e"># Starlink gateway (مثال محلي)
ping_targets:
  - name: "Starlink Gateway"
    host: "192.168.100.1"
http_targets:
  - name: "Internet HTTP"
    url: "https://1.1.1.1"</pre></div>
      <div class="card"><h4>رابط برج/PTP (TCP/HTTP)</h4><pre class="mono s-a1757b4e">tcp_targets:
  - name: "Tower Radio"
    host: "10.0.0.10"
    port: 443
http_targets:
  - name: "Radio Web"
    url: "http://10.0.0.10"</pre></div>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn ghost" id="svcq-copy-templates">نسخ كل القوالب</button>
      <button type="submit" class="btn primary">إغلاق</button>
    </div>
  </form>
</dialog>
<dialog id="customize" class="modal" aria-labelledby="cust-title">
  <form method="dialog">
    <h3 id="cust-title">تخصيص اللوحة</h3>
    <p class="hint">إظهار/إخفاء الويدجتس وترتيبها بالسحب. يمكنك أيضًا تطبيق قالب جاهز أو تصدير/استيراد التخطيط.</p>
    <div class="rowline s-9db1d1b4">
      <span class="hint">قوالب جاهزة:</span>
      <button type="button" class="btn ghost mini" id="widgets-preset-noc">NOC</button>
      <button type="button" class="btn ghost mini" id="widgets-preset-network">شبكة</button>
      <button type="button" class="btn ghost mini" id="widgets-preset-servers">خوادم</button>
    </div>
    <div id="widget-list" class="widget-list"></div>
    <label class="checks s-74509455">
      <input type="checkbox" id="w-notif"> تنبيهات المتصفح عند انقطاع/عودة (بعد منح الإذن)
    </label>
    <div class="modal-actions">
      <button type="button" class="btn ghost" id="widgets-export">تصدير</button>
      <button type="button" class="btn ghost" id="widgets-share">مشاركة</button>
      <button type="button" class="btn ghost" id="widgets-import">استيراد</button>
      <input type="file" id="widgets-import-file" accept="application/json" hidden>
      <button type="button" class="btn ghost" id="widgets-reset">إعادة ضبط</button>
      <button type="submit" class="btn primary">تم</button>
    </div>
  </form>
</dialog>
<dialog id="firstrun" class="modal" aria-labelledby="fr-title">
  <form method="dialog" id="firstrun-form">
    <h3 id="fr-title">أهلاً بك في نبض 👋</h3>
    <p class="hint">خطوات سريعة للبدء — يمكنك تخطيها الآن والإكمال من الإعدادات لاحقاً.</p>
    <label>اللغة / Language<select id="fr-lang"><option value="ar">العربية</option><option value="en">English</option></select></label>
    <label>1) كلمة مرور المدير (مستحسن)<input id="fr-pass" type="password" autocomplete="new-password" placeholder="اتركها فارغة للمتابعة بدون كلمة مرور"></label>
    <div class="grid2">
      <label>2) أول جهاز — الاسم<input id="fr-name" placeholder="مثل: Router-Main"></label>
      <label>عنوان IP<input id="fr-ip" placeholder="192.168.1.1"></label>
    </div>
    <details id="fr-advanced">
      <summary>خيارات إضافية (اختياري): SNMP وتيليجرام والنسخ الاحتياطي</summary>
    <label>3) SNMP community (اختياري)<input id="fr-comm" placeholder="مثل: read-only-community"></label>
    <div class="grid2">
      <label>4) تيليجرام — توكن البوت (اختياري)<input id="fr-tg-token" placeholder="123456:ABC…" autocomplete="off"></label>
      <label>معرّف المحادثة<input id="fr-tg-chat" placeholder="-1001234567890"></label>
    </div>
    <div class="modal-actions s-59a5a8dd">
      <button type="button" class="btn ghost" id="fr-tg-test">حفظ واختبار تيليجرام</button>
    </div>
    <label class="check"><input type="checkbox" id="fr-backup" checked> إنشاء نسخة احتياطية أولى الآن</label>
    </details>
    <div id="fr-msg" class="msg" hidden></div>
    <div class="modal-actions">
      <button type="button" class="btn primary" id="fr-save">حفظ والبدء</button>
      <button type="button" class="btn ghost" id="fr-skip">تخطي الآن</button>
    </div>
  </form>
</dialog>
<dialog id="shortcuts" class="modal" aria-labelledby="shortcuts-title">
  <h3 id="shortcuts-title">اختصارات لوحة المفاتيح</h3>
  <div class="shortcut-list">
    <div><kbd>Ctrl/⌘ + K</kbd><span>لوحة الأوامر والبحث السريع</span></div>
    <div><kbd>/</kbd><span>بحث عن جهاز</span></div>
    <div><kbd>R</kbd><span>تحديث البيانات</span></div>
    <div><kbd>1</kbd><span>الأجهزة</span></div>
    <div><kbd>2</kbd><span>الخريطة</span></div>
    <div><kbd>3</kbd><span>التقارير</span></div>
    <div><kbd>4</kbd><span>التنبيهات</span></div>
    <div><kbd>5</kbd><span>السجل</span></div>
    <div><kbd>6</kbd><span>البيانات</span></div>
    <div><kbd>?</kbd><span>هذه المساعدة</span></div>
    <div><kbd>Esc</kbd><span>إغلاق النافذة</span></div>
  </div>
  <form method="dialog" class="modal-actions"><button class="btn primary" type="submit">تم</button></form>
</dialog>
<dialog id="palette" class="modal palette" aria-labelledby="palette-title">
  <h3 id="palette-title" class="sr-only">لوحة الأوامر</h3>
  <input id="palette-q" type="search" placeholder="ابحث عن أمر أو صفحة…" autocomplete="off" aria-label="بحث الأوامر">
  <div id="palette-list" role="listbox" aria-label="الأوامر"></div>
  <p class="hint">الأسهم للتنقل · Enter للتنفيذ · Esc للإغلاق</p>
</dialog>
</body></html><dialog id="detail" class="modal wide" aria-labelledby="dettitle">
  <form id="detail-form">
    <h3 id="dettitle">تفاصيل الجهاز</h3>
    <dl id="det-body" class="detail-grid"></dl>

    <div class="sect">
      <h4>مراقبة SNMP <span id="det-snmp-at" class="hint"></span></h4>
      <div class="tabs" id="det-tabs">
        <button type="button" data-tab="system" class="active">النظام</button>
        <button type="button" data-tab="ports">المنافذ</button>
        <button type="button" data-tab="counters">عدادات المنفذ</button>
        <button type="button" data-tab="sfp">SFP الضوئي</button>
        <button type="button" data-tab="wifi">اللاسلكي</button>
        <button type="button" data-tab="sensors">مستشعراتي</button>
        <button type="button" data-tab="traffic">الحركة</button>
      </div>
      <div id="det-pane" class="snmp-pane"><span class="hint">جارٍ جلب بيانات SNMP…</span></div>
      <div class="modal-actions">
        <button type="button" class="btn" id="det-snmp-poll">⟳ استعلام SNMP الآن</button>
        <button type="button" class="btn ghost" id="det-snmp-test">اختبار SNMP</button>
        <span class="hint s-8c5865f3" id="det-snmp-hint"></span>
      </div>
    </div>

    <div class="sect">
      <h4>وضع الصيانة</h4>
      <div class="hint" id="det-maint-hint">غير مفعّل — تُرسل التنبيهات عند أي مشكلة.</div>
      <div class="modal-actions">
        <button type="button" class="btn mini" data-maint="30">30 دقيقة</button>
        <button type="button" class="btn mini" data-maint="120">ساعتان</button>
        <button type="button" class="btn mini" data-maint="480">8 ساعات</button>
        <button type="button" class="btn mini" data-maint="1440">24 ساعة</button>
        <button type="button" class="btn mini ghost" data-maint="0">إيقاف</button>
      </div>
    </div>

    <div class="sect">
      <h4>أدوات سريعة</h4>
      <div class="tool-grid">
        <button type="button" class="tool-card" id="tool-trace">
          <span class="tool-ic" aria-hidden="true">🛣️</span>
          <span class="tool-tx"><b>Traceroute بصري</b><small>أين توقف الاتصال وفي أي قفزة</small></span>
        </button>
        <button type="button" class="tool-card" id="tool-pathdiag">
          <span class="tool-ic" aria-hidden="true">📡</span>
          <span class="tool-tx"><b>فحص المسار الحي (MTR)</b><small>10 حزم لكل قفزة: فقدان% و Min/Avg/Max</small></span>
        </button>
        <button type="button" class="tool-card" id="tool-ports">
          <span class="tool-ic" aria-hidden="true">🔌</span>
          <span class="tool-tx"><b>فحص المنافذ</b><small>مفتوح/مغلق للخدمات الحساسة</small></span>
        </button>
        <button type="button" class="tool-card" id="tool-voice">
          <span class="tool-ic" aria-hidden="true">🎙️</span>
          <span class="tool-tx"><b>جودة الصوت/الفيديو (MOS)</b><small>Jitter / Loss / MOS من burst ping</small></span>
        </button>
        <button type="button" class="tool-card" id="tool-wol">
          <span class="tool-ic" aria-hidden="true">⚡</span>
          <span class="tool-tx"><b>تشغيل الجهاز (Wake-on-LAN)</b><small>إرسال Magic Packet عبر MAC</small></span>
        </button>
        <button type="button" class="tool-card danger" id="tool-reboot" hidden>
          <span class="tool-ic" aria-hidden="true">⏻</span>
          <span class="tool-tx"><b>إعادة تشغيل</b><small>SSH أو SNMP بكلمة مرور المدير</small></span>
        </button>
      </div>
      <div class="hint" id="tools-hint"></div>
      <div id="pathdiag-box" class="pathdiag-box" hidden>
        <div class="pathdiag-head">
          <div>
            <b id="pathdiag-title">فحص المسار الحي</b>
            <div class="hint" id="pathdiag-sub">—</div>
          </div>
          <button type="button" class="btn mini ghost" id="pathdiag-stop" hidden>إيقاف العرض</button>
        </div>
        <div id="pathdiag-msg" class="msg" hidden></div>
        <div class="tw pathdiag-wrap">
          <table class="tbl compact pathdiag-tbl">
            <thead><tr><th>#</th><th>Hop / IP</th><th>Loss%</th><th>Sent</th><th>Last</th><th>Min</th><th>Avg</th><th>Max</th><th>الحالة</th></tr></thead>
            <tbody id="pathdiag-body"><tr><td colspan="9" class="hint">لم يبدأ الفحص بعد.</td></tr></tbody>
          </table>
        </div>
      </div>
      <div id="voice-box" class="pathdiag-box" hidden>
        <div class="pathdiag-head"><div><b>فحص جودة الصوت/الفيديو (MOS/Jitter)</b><div class="hint" id="voice-sub">—</div></div></div>
        <div id="voice-msg" class="msg" hidden></div>
        <div id="voice-grid" class="voice-grid"></div>
      </div>
    </div>

    <div class="sect">
      <h4>المنافذ والخدمات المفتوحة (TCP)</h4>
      <div id="det-ports" class="ports"><span class="hint">لم يُفحص بعد.</span></div>
      <div id="det-msg" class="msg" hidden></div>
    </div>
    <div class="sect">
      <h4>ملاحظات وسجل الصيانة</h4>
      <div class="note-compose">
        <select id="note-kind" class="sel mini">
          <option value="note">ملاحظة</option>
          <option value="maintenance">صيانة</option>
          <option value="location">موقع/تركيب</option>
          <option value="credential">وصول/كلمة مرور</option>
          <option value="other">أخرى</option>
        </select>
        <input class="s-2f7ab6d1" id="note-text" maxlength="2000" placeholder="مثال: تم تغيير مزود الطاقة 2026-05-01 / الجهاز في الرف العلوي...">
        <button type="button" class="btn mini primary" id="note-add">حفظ الملاحظة</button>
      </div>
      <div id="note-msg" class="msg" hidden></div>
      <div id="det-notes" class="notes-list"><span class="hint">لا توجد ملاحظات بعد.</span></div>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn primary" id="det-check">فحص منافذ TCP الآن</button>
      <button type="button" class="btn" id="det-qr">بطاقة QR</button>
      <button type="button" class="btn ghost s-8c5865f3" id="det-close">إغلاق</button>
    </div>
  </form>
</dialog>

<dialog id="maint" class="modal" aria-labelledby="mtitle">
  <form>
    <h3 id="mtitle">وضع الصيانة</h3>
    <div id="maint-text" class="hint"></div>
    <div class="modal-actions" id="maint-opts">
      <button type="button" class="btn" data-min="30">30 دقيقة</button>
      <button type="button" class="btn" data-min="120">ساعتان</button>
      <button type="button" class="btn" data-min="480">8 ساعات</button>
      <button type="button" class="btn" data-min="1440">24 ساعة</button>
      <button type="button" class="btn ghost" data-min="0">إيقاف الصيانة</button>
    </div>
    <hr class="s-ecd6309e">
    <h4 class="s-ad7f18b1">نافذة صيانة محددة</h4>
    <div class="hint">اختر أجهزة أو قسماً كاملاً وفترة زمنية. يستمر جمع البيانات، لكن تتوقف التنبيهات ويُستبعد الوقت من تقارير SLA.</div>
    <div class="grid2">
      <label>النطاق<select id="mw-scope"></select></label>
      <label>السبب<input id="mw-reason" type="text" maxlength="300" placeholder="اختياري: انقطاع كهرباء مخطط"></label>
      <label>من<input id="mw-start" type="datetime-local"></label>
      <label>إلى<input id="mw-end" type="datetime-local"></label>
    </div>
    <div class="modal-actions"><button type="button" class="btn primary mini" id="mw-add">جدولة النافذة</button></div>
    <div id="mw-list" class="alerts"></div>
    <hr class="s-ecd6309e">
    <h4 class="s-ad7f18b1">صيانة أسبوعية متكررة</h4>
    <div class="grid2">
      <label>النطاق<select id="ms-scope"></select></label>
      <label>اليوم<select id="ms-day">
        <option value="0">الإثنين</option><option value="1">الثلاثاء</option>
        <option value="2">الأربعاء</option><option value="3">الخميس</option>
        <option value="4">الجمعة</option><option value="5">السبت</option>
        <option value="6">الأحد</option>
      </select></label>
      <label>البداية<input id="ms-start" type="time" value="02:00"></label>
      <label>المدة (دقائق)<input id="ms-dur" type="number" min="5" max="1440" value="60"></label>
      <label>السبب<input id="ms-reason" type="text" maxlength="300" placeholder="اختياري"></label>
    </div>
    <div class="modal-actions"><button type="button" class="btn mini" id="ms-add">إضافة الجدول</button></div>
    <div id="ms-list" class="alerts"></div>
    <div class="modal-actions">
      <button type="button" class="btn ghost s-8c5865f3" id="maint-close">إغلاق</button>
    </div>
  </form>
</dialog>

<dialog id="tools-dlg" class="modal wide" aria-labelledby="tools-title">
  <form>
    <h3 id="tools-title">أداة تشخيص</h3>
    <div id="tools-body" class="tools-body"></div>
    <div class="modal-actions">
      <button type="button" class="btn ghost s-8c5865f3" id="tools-close">إغلاق</button>
    </div>
  </form>
</dialog>

<dialog id="reboot-dlg" class="modal" aria-labelledby="rb-title">
  <form>
    <h3 id="rb-title">إعادة تشغيل عن بُعد</h3>
    <p class="hint">سيُرسل أمر إعادة تشغيل إلى <b id="rb-device">—</b>. سينقطع الاتصال مؤقتاً حتى يعود الجهاز.</p>
    <div class="sect">
      <h4>طريقة التنفيذ</h4>
      <div id="rb-methods" class="checks"></div>
    </div>
    <label>كلمة مرور المدير
      <input type="password" id="rb-pass" autocomplete="current-password" placeholder="مطلوبة للتأكيد">
    </label>
    <div id="rb-msg" class="msg" hidden></div>
    <div class="modal-actions">
      <button type="button" class="btn danger" id="rb-go">تأكيد إعادة التشغيل</button>
      <button type="button" class="btn ghost s-8c5865f3" id="rb-cancel">إلغاء</button>
    </div>
  </form>
</dialog>

<dialog id="pwa-dlg" class="modal" aria-labelledby="pwa-title">
  <form>
    <h3 id="pwa-title">📱 تطبيق نبض على الجوال</h3>
    <p class="hint">ثبّت نبض كتطبيق على جوالك مباشرة من الموقع — بدون متجر Google Play أو App Store.</p>
    <div id="pwa-state" class="hint" role="status"></div>
    <div class="modal-actions">
      <button type="button" class="btn primary" id="pwa-install">تثبيت الآن</button>
      <button type="button" class="btn ghost" id="pwa-copy">نسخ رابط الموقع</button>
      <a class="btn ghost" href="/app" target="_blank" rel="noopener">صفحة الشرح</a>
    </div>
    <div class="pwa-steps">
      <div><b>أندرويد — Chrome</b><span class="hint">قائمة ⋮ ← «تثبيت التطبيق» أو «إضافة إلى الشاشة الرئيسية» ← تأكيد.</span></div>
      <div><b>آيفون — Safari</b><span class="hint">زر المشاركة ⬆️ ← «إضافة إلى الشاشة الرئيسية» ← إضافة.</span></div>
    </div>
    <p class="hint s-d2c171b1">بعد التثبيت يفتح نبض بملء الشاشة مثل أي تطبيق، ويعمل الكاش للأصول عند بطء الشبكة.</p>
    <div class="modal-actions">
      <button type="button" class="btn ghost s-8c5865f3" id="pwa-close">إغلاق</button>
    </div>
  </form>
</dialog>

<dialog id="asset-dlg" class="modal" aria-labelledby="asset-title">
  <form>
    <h3 id="asset-title">بطاقة هوية الجهاز (QR)</h3>
    <div id="asset-card" class="asset-card">
      <div class="asset-qr" id="asset-qr"></div>
      <div class="asset-meta">
        <div class="asset-name" id="asset-name">—</div>
        <div class="asset-line" id="asset-ip">—</div>
        <div class="asset-line" id="asset-kind">—</div>
        <div class="asset-line" id="asset-group">—</div>
        <div class="asset-line" id="asset-parent">—</div>
        <div class="asset-url" id="asset-url">—</div>
      </div>
    </div>
    <div class="hint">اطبع هذه البطاقة وألصقها على الجهاز. عند مسح QR يفتح تفاصيل الجهاز مباشرة في نبض (يتطلب وصول للشبكة/الخادم).</div>
    <div class="modal-actions">
      <button type="button" class="btn primary" id="asset-print">طباعة</button>
      <button type="button" class="btn ghost" id="asset-close">إغلاق</button>
    </div>
  </form>
</dialog>

<script src="/static/vendor/bootstrap.bundle.min.js?v=__V__" defer></script>
<script src="/static/qrcode.min.js?v=__V__" defer></script>
<script src="/static/i18n.js?v=__V__" defer></script>
<script src="/static/app.js?v=__V__" defer></script><script src="/static/features.js?v=__V__" defer></script></body></html>"""
