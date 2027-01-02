# نشر ديمو نبض على دومين مجاني

## الخيار الأسرع: Render (مجاني، دومين *.onrender.com)
1. أنشئ حساباً على render.com واربط GitHub.
2. New ← Blueprint ← اختر مستودع Nabd (يقرأ render.yaml تلقائياً).
3. Deploy — بعد دقائق يصير عندك رابط مثل https://nabd-demo.onrender.com
   يفتح الديمو مباشرة للقراءة فقط.
ملاحظة: الخطة المجانية تنام بعد خمول، أول فتح بعد النوم يأخذ ~دقيقة.

## بدائل مجانية
- Hugging Face Spaces: Space جديد بنوع Docker، ارفع ملفات المشروع،
  واضبط المتغيرات NABD_DEMO=1 وNABD_HOST=0.0.0.0 (المنفذ 7860 عبر PORT).
- Oracle Cloud Always Free: خادم كامل مجاني دائماً، شغّل
  docker-compose.demo.yml واربط دوميناً مجانياً من DuckDNS مع HTTPS.
- Koyeb / Fly.io: خطط مجانية محدودة، نفس صورة Docker والمتغيرات.

## دومين مجاني باسمك
- DuckDNS أو No-IP: اسم فرعي مجاني يشير لخادمك (مناسب مع Oracle).
- مع Render تحصل على اسم فرعي جاهز مع HTTPS بدون إعداد.
