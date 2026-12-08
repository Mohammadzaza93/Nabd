# المساهمة في نبض (CONTRIBUTING)

شكراً لاهتمامك بالمساهمة! نبض مشروع مراقبة شبكات عربي مفتوح المصدر.

## التشغيل محلياً
```bash
python -m venv .venv && . .venv/bin/activate   # ويندوز: .venv\Scripts\activate
pip install -r requirements.txt
cp config.example.yaml config.yaml
cp devices.example.csv devices.csv
python nabd.py
```
اللوحة على `http://127.0.0.1:8080` (أو المنفذ في `config.yaml`).

## الاختبارات
```bash
pip install pytest ruff
python -m pytest tests -q
ruff check .
python tests/test_auth.py     # اختبارات مستقلة بالتشغيل المباشر
```
كل تغيير كبير يجب أن يصاحبه اختبار.

## أسلوب المساهمة
1. افتح Issue أولاً للنقاش إذا كان التغيير كبيراً.
2. أنشئ فرعاً باسم واضح: `fix/…` أو `feature/…`.
3. التزم بأسلوب الكود المحيط (تعليقات عربية موجزة، دوال صغيرة).
4. أضف/حدّث الاختبارات و`CHANGELOG.md` عند الحاجة.
5. أرسل PR ووصف فيه: المشكلة، الحل، طريقة الاختبار.

## بنية المشروع
- `nabd.py` — التطبيق الرئيسي (قيد التقسيم تدريجياً، انظر `ROADMAP.md`).
- `backend/` — الوحدات المنطقية (auth، alerts، diagnosis، storage...).
- `collector/` — جامع الفحوص.
- `web/` — Blueprints الويب (PWA).
- `static/` — واجهة اللوحة (CSS/JS).
- `tests/` — الاختبارات.

## الأمان
لا تفتح Issue عامة لثغرة أمنية — راجع [SECURITY.md](SECURITY.md).
