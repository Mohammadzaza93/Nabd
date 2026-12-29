# -*- coding: utf-8 -*-
"""مركز حل المشاكل: يحوّل التنبيهات والتشخيص إلى بطاقات «وين؟ شو؟ كيف تنحل؟».

دوال نقية بلا شبكة ولا قاعدة بيانات: المدخلات لقطات جاهزة (تنبيهات نشطة،
أجهزة، تشخيصات الانقطاعات المفتوحة، حالة الإنترنت، حالة SNMP، عملاء إشارة
ضعيفة)، والمخرجات بطاقات مرتبة خطورة فيها المكان وسلسلة التبعية والسبب
المرجّح والأدلة وخطوات حل عملية آمنة وطريقة التحقق ونص تقرير للفني.

الهدف أن يجيب الموقع المستخدم صراحة: أين المشكلة بالضبط، وما هي، وكيف
يحلها خطوة بخطوة، ومتى يصعّد للفني أو مزود الخدمة.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from backend.core.diagnosis import descendants

SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}
SEVERITY_LABEL = {"critical": "حرجة", "warning": "تحذير", "info": "معلومة"}


def _step(action: str, expect: str, if_not: str) -> Dict[str, str]:
    return {"action": action, "expect": expect, "if_not": if_not}


def _chain(name: str, devices: Dict[str, dict]) -> List[Dict[str, str]]:
    """سلسلة التبعية من الجهاز صعوداً: الجهاز ← الأب (المنفذ) ← الجد..."""
    out, seen, current = [], set(), name
    while current and current in devices and current not in seen:
        seen.add(current)
        dev = devices[current]
        out.append({"name": current, "ip": str(dev.get("ip") or ""),
                    "port": str(dev.get("parent_port") or ""),
                    "status": str(dev.get("eff") or dev.get("raw") or "")})
        current = str(dev.get("parent") or "")
    return out


def _affected(name: str, devices: Dict[str, dict],
              diagnosis: Optional[dict]) -> List[str]:
    names = [n for n in descendants(name, devices)
             if devices[n].get("eff") in ("down", "unreachable")
             or devices[n].get("raw") == "down"]
    for n in (diagnosis or {}).get("affected") or []:
        if n not in names:
            names.append(n)
    return names


def _fmt_since(since: Optional[float], now: float) -> str:
    if not since:
        return "غير معروف"
    seconds = max(0, int(now - since))
    if seconds < 60:
        return f"منذ {seconds} ثانية"
    if seconds < 3600:
        return f"منذ {seconds // 60} دقيقة"
    if seconds < 86400:
        return f"منذ {seconds // 3600} ساعة و{(seconds % 3600) // 60} دقيقة"
    return f"منذ {seconds // 86400} يوم و{(seconds % 86400) // 3600} ساعة"


# ---------------------------------------------------------------- خطوات الحل
# كل خطوة: شو تعمل، شو النتيجة المتوقعة، وإذا ما زبطت شو بعدها.
# خطوات آمنة: لا فصل كهرباء عشوائي ولا إعادة ضبط مصنع كخطوة أولى.

def _steps_device_down(code: str, name: str, parent: str, port: str) -> List[dict]:
    where_port = f"المنفذ {port} على «{parent}»" if parent and port else (
        f"منفذ الجهاز على «{parent}»" if parent else "منفذ الجهاز على السويتش")
    if code == "port_disabled":
        return [
            _step(f"افتح إعدادات «{parent}» وفعّل {where_port} (Enable) إن كان معطّلاً، "
                  "بعد التأكد أن لا أحد عطّله قصداً لصيانة.",
                  "يظهر المنفذ متصلاً (Link up) ويعود الجهاز للرد خلال دقيقة.",
                  "إذا بقي بلا رابط، انتقل لفحص الكابل والكهرباء في الخطوة التالية."),
            _step("تأكد أن كابل الجهاز موصول جيداً من الطرفين وأن لمبة المنفذ تضيء.",
                  "لمبة المنفذ تضيء أو تومض مع الحركة.",
                  "جرّب منفذاً آخر معروفاً أنه يعمل؛ إن عمل فالمشكلة في المنفذ الأصلي."),
            _step("إن بقي الجهاز صامتاً، أعد تشغيله وحده (فصل وتوصيل بعد 10 ثوانٍ) "
                  "إن كان ذلك آمناً لعمله.",
                  "يعود الجهاز أخضر في نبض خلال دقائق.",
                  "صعّد للفني مع تقرير هذه البطاقة؛ قد يكون الجهاز نفسه معطّلاً."),
        ]
    if code == "link_down":
        return [
            _step(f"اذهب إلى الجهاز «{name}» وتأكد أن الكهرباء واصلة إليه "
                  "(لمبة الطاقة، أو PoE من السويتش إن كان يتغذى منه).",
                  "لمبة الطاقة مضيئة.",
                  "إن لم تصل كهرباء: افحص المحوّل/المقبس، وإن كان PoE تأكد أن "
                  f"{where_port} يغذّي PoE ولم يتجاوز حد طاقة السويتش."),
            _step(f"افحص الكابل بين الجهاز و{where_port}: موصول جيداً، بلا قطع أو ثني حاد، "
                  "ولمبة المنفذ تضيء.",
                  "لمبة المنفذ تضيء ويعود الرابط.",
                  "بدّل الكابل بكابل معروف السلامة، أو انقل الجهاز مؤقتاً لمنفذ آخر يعمل."),
            _step("إن أضاءت اللمبات وبقي صامتاً، أعد تشغيل الجهاز وحده إن كان آمناً.",
                  "يعود أخضر في نبض خلال دقائق.",
                  "صعّد للفني مع التقرير؛ الاحتمال الأقوى عطل في الجهاز أو منفذه."),
        ]
    if code == "device_hang":
        return [
            _step("الرابط متصل لكن الجهاز لا يرد: جرّب فتح صفحته/خدمته من جهاز على نفس الشبكة.",
                  "إن فتحت، فالمشكلة في ردّه على ping فقط لا في عمله.",
                  "إن لم تفتح، فالجهاز على الأرجح معلّق؛ انتقل للخطوة التالية."),
            _step("أعد تشغيل الجهاز وحده بأمان (من صفحته إن أمكن، وإلا فصل وتوصيل بعد 10 ثوانٍ) "
                  "في وقت لا يضر عمله.",
                  "يعود أخضر في نبض وتبقى حالته مستقرة.",
                  "إن تكرر التعليق، حدّث برنامجه الثابت (Firmware) من مصدره الرسمي أو صعّد للفني."),
            _step("تأكد أن عنوان IP الجهاز لم يتغير ولم يأخذه جهاز آخر (تعارض عناوين).",
                  "عنوان واحد ثابت للجهاز، يفضّل حجز DHCP أو عنوان ثابت موثّق.",
                  "إن وجد تعارض، غيّر عنوان أحد الجهازين وحدّثه في نبض."),
        ]
    if code == "icmp_only":
        return [
            _step("الجهاز يعمل ويرد على خدماته لكنه لا يرد على ping: افتح صفحته/خدمته للتأكد.",
                  "الخدمة تعمل؛ لا حاجة لأي إصلاح عاجل في الجهاز.",
                  "إن لم تعمل الخدمة أيضاً، عامله كجهاز ساقط وافحص الكهرباء والكابل."),
            _step("فعّل الرد على ICMP/ping في جدار حماية الجهاز إن كان محظوراً، "
                  "أو راقبه بخدمة TCP بدل ping في نبض.",
                  "يعود أخضر في نبض دون إنذارات كاذبة.",
                  "إن كان المعالج مثقلاً فيهمل ping، خفف الحمل عنه كما في بطاقة المعالج العالي."),
        ]
    if code in ("segment", "group"):
        return [
            _step("عدة أجهزة توقفت معاً: ابدأ من المشترك بينها — كهرباء المكان/الغرفة أولاً.",
                  "إن عادت الكهرباء تعود الأجهزة تباعاً خلال دقائق.",
                  "إن كانت الكهرباء سليمة، افحص الوصلة المغذية للمكان (كابل/ألياف/رابط لاسلكي)."),
            _step(f"افحص الجهاز الذي تتغذى منه المجموعة{(' «' + parent + '»') if parent else ''} "
                  "ومنافذه ولمباتها.",
                  "المنافذ متصلة واللمبات تومض مع الحركة.",
                  "بدّل الكابل المغذي أو جرّب منفذاً آخر؛ إن بقيت المجموعة صامتة صعّد للفني."),
            _step("لا تعبث بالأجهزة الطرفية واحداً واحداً قبل إصلاح المشترك؛ "
                  "غالباً تعود كلها معاً عند إصلاحه.",
                  "تختفي البطاقة ويعود الكل أخضر.",
                  "إن عاد بعضها وبقي جهاز واحد، عالجه كبطاقة جهاز ساقط منفصلة."),
        ]
    # no_response / افتراضي
    return [
        _step(f"تأكد أولاً أن كهرباء «{name}» واصلة (لمبة الطاقة أو PoE) "
              "وأن لا صيانة أو فصل مقصود في مكانه.",
              "اللمبة مضيئة والجهاز يبدأ الإقلاع.",
              "إن لا كهرباء: افحص المحوّل والمقبس، وإن كان PoE فافحص منفذ السويتش وحدّ طاقته."),
        _step(f"افحص وصلة الشبكة: الكابل إلى {where_port} موصول جيداً ولمبة المنفذ تضيء، "
              "أو الإشارة اللاسلكية إن كان لاسلكياً.",
              "لمبة المنفذ تضيء/تومض.",
              "بدّل الكابل أو جرّب منفذاً آخر معروفاً؛ إن عمل فالمشكلة كابل أو منفذ."),
        _step("إن وصلته الكهرباء والرابط وبقي صامتاً، أعد تشغيله وحده إن كان آمناً لعمله.",
              "يعود أخضر في نبض خلال دقائق.",
              "صعّد للفني مع تقرير البطاقة؛ غالباً عطل جهاز أو عنوان IP متغير/متعارض."),
    ]


def _steps_for(kind: str, ctx: Dict[str, str]) -> List[dict]:
    name, parent, port = ctx["name"], ctx["parent"], ctx["port"]
    if kind == "device_down":
        return _steps_device_down(ctx.get("code") or "", name, parent, port)
    if kind == "unreachable":
        return [
            _step(f"لا تصلح «{name}» نفسه الآن: المشكلة عند الجهاز الأعلى "
                  f"{('«' + parent + '»') if parent else ''} الذي يغذّيه. "
                  "افتح بطاقته في هذا المركز وعالجها أولاً.",
                  "عند عودة الأب تعود الأجهزة خلفه تلقائياً غالباً.",
                  "إن عاد الأب وبقي هذا صامتاً، افحص كابله وكهرباءه كبطاقة جهاز ساقط."),
            _step("تأكد فقط أن كهرباء الجهاز نفسه واصلة أثناء انتظار إصلاح الأب.",
                  "لمبة الطاقة مضيئة، فيعود فور عودة الوصلة.",
                  "إن لا كهرباء، أصلحها بالتوازي حتى لا تبقى مشكلتان."),
        ]
    if kind == "internet_down":
        return [
            _step("تأكد أن الراوتر الرئيسي يعمل وأن لمبة الإنترنت/الخط (DSL/ألياف/5G) طبيعية، "
                  "وأن الشبكة المحلية نفسها تعمل (الأجهزة الداخلية ترد).",
                  "إن كانت لمبة الخط حمراء/مطفأة فالمشكلة في الخط أو المزود غالباً.",
                  "إن كانت اللمبات طبيعية والإنترنت مقطوع، أعد تشغيل الراوتر وحده وانتظر 3–5 دقائق."),
            _step("افحص كابل الخط الداخل (ألياف/هاتف) من المقبس إلى الراوتر: موصول جيداً، "
                  "بلا ثني حاد في الألياف ولا قطع ظاهر.",
                  "تعود لمبة الخط طبيعية ويعود الإنترنت.",
                  "لا تلمس علبة الألياف الخارجية؛ إن شككت بها صعّد للمزود."),
            _step("إن بقي مقطوعاً أكثر من 15 دقيقة بعد إعادة التشغيل، اتصل بمزود الخدمة "
                  "وأخبره: منذ متى، حالة اللمبات، وأنك أعدت التشغيل وفحصت الكابل.",
                  "المزود يفحص الخط من طرفه ويعطيك رقم بلاغ وموعداً.",
                  "احتفظ برقم البلاغ وتابع به؛ وإن تكرر الانقطاع اطلب فحص خط ميدانياً."),
        ]
    if kind == "port_down":
        return [
            _step(f"المنفذ {port or 'المذكور'} على «{name}» كان مستخدماً وصار بلا رابط: "
                  "تأكد أن الجهاز الموصول به يعمل وواصلته الكهرباء.",
                  "عند تشغيل الجهاز الموصول يعود الرابط فوراً.",
                  "إن كان يعمل، افحص الكابل بينه وبين المنفذ من الطرفين."),
            _step("بدّل الكابل أو انقل الجهاز مؤقتاً إلى منفذ آخر يعمل على نفس السويتش.",
                  "إن عمل على المنفذ الآخر فالمشكلة كابل أو منفذ أصلي.",
                  "إن بقي صامتاً على منفذ سليم، فالمشكلة في الجهاز الموصول نفسه."),
            _step("تأكد من إعدادات المنفذ في السويتش: مفعّل، والسرعة/الازدواج تلقائيان ما لم يكن مقصوداً غير ذلك.",
                  "يعود الرابط بسرعته المعتادة.",
                  "صعّد للفني مع التقرير إن تكرر سقوط المنفذ أو ظهرت أخطاء كثيرة عليه."),
        ]
    if kind == "high_cpu":
        return [
            _step(f"افتح صفحة/واجهة «{name}» وراقب المعالج دقائق: هل الحمل لحظي أم ثابت عالٍ؟",
                  "الحمل اللحظي ينخفض وحده؛ الثابت يحتاج سبباً.",
                  "إن بقي عالياً، ابحث عن عملية/خدمة تستهلكه أو حركة غير معتادة (حلقة شبكة، هجوم، نسخ كبير)."),
            _step("خفف الحمل: أوقف مؤقتاً ما لا يلزم (نسخ احتياطي، تحديث، خدمة ثقيلة) "
                  "وراقب الانخفاض، وافحص حرارة الجهاز وتهويته.",
                  "ينخفض المعالج تحت الحد ويستقر.",
                  "إن لم ينخفض، حدّث البرنامج الثابت رسمياً أو أعد التشغيل في وقت آمن."),
            _step("إن تكرر الارتفاع يومياً في نفس الوقت، وثّق الوقت والسبب المرجّح وصعّد للفني؛ "
                  "قد يحتاج الجهاز ترقية أو إعادة توزيع حمل.",
                  "خطة واضحة بدل إعادة تشغيل متكررة.",
                  "لا تعيد ضبط المصنع؛ لن يحل حملاً سببه حركة أو خدمة."),
        ]
    if kind == "high_mem":
        return [
            _step(f"راقب ذاكرة «{name}» عبر الوقت: تصعد ببطء ولا تنزل (تسرّب) أم تقفز مع خدمة معينة؟",
                  "القفزة مع خدمة تُحل بتخفيفها؛ الصعود البطيء المستمر علامة تسرّب برمجي.",
                  "وثّق النمط؛ يفيد الفني كثيراً."),
            _step("خفف الخدمات غير اللازمة وحدّث البرنامج الثابت من مصدره الرسمي إن توفر إصلاح.",
                  "تستقر الذاكرة تحت الحد.",
                  "إن استمر الصعود، جدوِل إعادة تشغيل آمنة خارج وقت العمل كحل مؤقت فقط."),
            _step("صعّد للفني/المورّد مع النمط الموثق إن تكرر؛ إعادة التشغيل الدائمة ليست حلاً.",
                  "إصلاح جذري أو استبدال جهاز ضعيف الموارد.",
                  "راقب بعد الحل أسبوعاً في تقارير نبض للتأكد."),
        ]
    if kind == "high_rtt":
        return [
            _step("التأخير عالٍ لكن الجهاز يرد: افحص ازدحام الوصلة إليه "
                  "(حركة كبيرة، نسخ احتياطي، مستخدم يستهلك الخط) من رسوم الحركة في نبض.",
                  "ينخفض التأخير عند انتهاء الازدحام.",
                  "إن بقي عالياً بلا ازدحام، افحص جودة الرابط في الخطوة التالية."),
            _step("افحص الوصلة الفيزيائية/اللاسلكية: كابل سليم، منفذ بلا أخطاء كثيرة، "
                  "أو إشارة لاسلكية قوية بلا تداخل قنوات.",
                  "أخطاء المنفذ قليلة والإشارة قوية والتأخير طبيعي.",
                  "بدّل الكابل/المنفذ، أو غيّر قناة الواي فاي وموضع نقطة الوصول."),
            _step("إن كان التأخير نحو الإنترنت فقط، فالمشكلة غالباً ازدحام خط المزود أو عنده؛ "
                  "قارن وقت الذروة بغيره ووثّق الأرقام قبل الاتصال به.",
                  "أرقام موثقة تساعد المزود على الفحص.",
                  "فعّل QoS في الراوتر إن توفر لإعطاء الأولوية للخدمات المهمة."),
        ]
    if kind == "sfp_low":
        return [
            _step("إشارة الألياف المستقبلة ضعيفة: لا تفصل الألياف عشوائياً؛ "
                  "افحص أولاً أن الموصلات مدخلة جيداً بلا ثني حاد في الكابل.",
                  "تتحسن القراءة فور إحكام التوصيل إن كان مرتخياً.",
                  "إن لم تتحسن، نظّف الموصلات بأدوات تنظيف الألياف المخصصة فقط إن توفرت وكنت مدرّباً."),
            _step("قارن قراءة الطرفين إن أمكن: ضعف في اتجاه واحد يوجّهك للمرسِل أو مسار واحد من الألياف.",
                  "تحديد الطرف المشتبه بدل تبديل كل شيء.",
                  "بدّل وحدة SFP بأخرى مطابقة معروفة السلامة في طرف واحد كل مرة وراقب."),
            _step("إن بقيت ضعيفة، صعّد لفني ألياف لقياس الفقد بجهاز قياس؛ "
                  "قد يكون كسر/ثني في المسار أو موصل تالف.",
                  "قياس دقيق يحدد مكان الفقد.",
                  "لا تنظر مباشرة في طرف الألياف أبداً؛ ضوءها غير مرئي وقد يؤذي العين."),
        ]
    if kind == "snmp_down":
        return [
            _step(f"«{name}» يرد على ping لكنه لا يرد على SNMP: تأكد أن خدمة SNMP مفعّلة فيه "
                  "وأن مجتمع القراءة (Community) أو بيانات v3 في نبض تطابق الجهاز.",
                  "تعود قراءات المنافذ والمعالج للظهور في نبض.",
                  "إن طابقت وبقي صامتاً، افحص جدار الحماية: منفذ UDP 161 مسموح من جهاز نبض فقط."),
            _step("تأكد أن الجهاز لا يحصر SNMP بعناوين محددة لا تشمل عنوان جهاز نبض الحالي.",
                  "بإضافة عنوان نبض لقائمة السماح تعود القراءات.",
                  "أعد تشغيل خدمة SNMP في الجهاز إن أمكن دون قطع عمله."),
            _step("لا تستخدم مجتمع «public»؛ عيّن مجتمع قراءة خاصاً أو SNMPv3 إن دعمه الجهاز.",
                  "مراقبة كاملة دون ثغرة معروفة.",
                  "إن بقي صامتاً صعّد للفني مع التقرير واسم الجهاز وطرازه."),
        ]
    if kind == "source_down":
        return [
            _step(f"مصدر بيانات العملاء «{name}» لا يرد أو يرفض الدخول، فبيانات المتصلين "
                  "قديمة لا تعني أنهم متصلون فعلاً. تأكد أن وحدة تحكم UniFi/الراوتر "
                  "يعمل وأن عنوانه في إعدادات نبض صحيح ويُفتح من جهاز نبض.",
                  "تفتح واجهة التحكم وتسجل الدخول بنجاح.",
                  "إن لم تفتح، عالج الجهاز/الخدمة نفسها أولاً كبطاقة جهاز ساقط."),
            _step("تأكد من بيانات الاعتماد: مفتاح API أو مستخدم/كلمة مرور صالحة وغير منتهية، "
                  "وأن اسم الموقع (site) في UniFi صحيح، وشهادة TLS موثوقة أو CA مضبوطة.",
                  "تنجح مزامنة العملاء ويتحدث وقت آخر نجاح في البطاقة.",
                  "إن رفض الدخول باستمرار، أنشئ مفتاح API جديداً بصلاحية قراءة وحدّثه في نبض."),
            _step("لا تحذف العملاء يدوياً أثناء تعطل المصدر؛ عند عودته ستتحدث حالاتهم "
                  "تلقائياً ومن غادر سيظهر غير متصل بعد قراءتين.",
                  "قائمة متصلين حديثة بوقت مزامنة جديد.",
                  "صعّد للفني مع التقرير إن بقي المصدر رافضاً رغم صحة البيانات."),
        ]
    if kind == "weak_client":
        return [
            _step(f"إشارة عميل/عملاء على نقطة الوصول «{name}» ضعيفة: قرّب الجهاز من النقطة "
                  "أو أزل العوائق (جدران سميكة، معدن) بينهما وجرّب.",
                  "ترتفع الإشارة فوق ‎-75 dBm وتستقر السرعة.",
                  "إن بقيت ضعيفة قرب النقطة، افحص هوائيات النقطة وقناتها في الخطوة التالية."),
            _step("غيّر قناة الواي فاي لقناة أقل ازدحاماً، وتأكد أن النقطة في مكان مرتفع مكشوف "
                  "لا داخل خزانة معدنية.",
                  "إشارة أقوى وتقطيع أقل.",
                  "إن كانت المساحة كبيرة، أضف نقطة وصول إضافية بسلك بدل رفع القدرة فقط."),
            _step("إن كان عميل واحد فقط ضعيفاً في كل الأماكن، فالمشكلة غالباً في جهازه/هوائيه؛ "
                  "جرّب جهازاً آخر في نفس المكان للمقارنة.",
                  "تحديد إن كانت المشكلة مكاناً أم جهازاً.",
                  "حدّث تعريف/نظام العميل أو صعّد للفني مع أسماء العملاء المتأثرين."),
        ]
    if kind == "custom_sensor":
        return [
            _step(f"قيمة مستشعر على «{name}» تجاوزت حدّها: افتح تفاصيل الجهاز في نبض "
                  "وتأكد من القيمة الحالية واتجاهها (تصعد أم عادت طبيعية).",
                  "إن عادت طبيعية فكانت قفزة عابرة؛ راقبها.",
                  "إن بقيت متجاوزة، عالج السبب الفيزيائي الذي يقيسه المستشعر (حرارة، جهد، باب...)."),
            _step("تأكد أن حدّي التحذير/الخطر للمستشعر مضبوطان على قيم واقعية لبيئته، "
                  "لا حدوداً ضيقة تولّد إنذارات كاذبة.",
                  "إنذارات ذات معنى فقط.",
                  "وثّق القيم الطبيعية أسبوعاً قبل تغيير الحدود."),
        ]
    # generic / security
    return [
        _step("راجع تفاصيل التنبيه في مركز التنبيهات وافتح تفاصيل الجهاز للتأكد من الحالة الحالية.",
              "تأكيد أن المشكلة ما زالت قائمة وليست عابرة.",
              "إن اختفت، راقب تكرارها في السجل."),
        _step("إن بدت أمنية (جهاز غريب/تعارض عناوين): حدّد الجهاز من اسمه وعنوانه ومكانه "
              "قبل أي فصل، وتأكد أنه ليس جهازاً مشروعاً جديداً.",
              "تمييز المشروع من الغريب دون قطع عمل أحد.",
              "إن كان غريباً فعلاً، اعزله من المنفذ/الواي فاي وصعّد للمسؤول مع التقرير."),
    ]


_VERIFY = {
    "device_down": "يختفي من هذا المركز ويعود أخضر في صفحة الأجهزة، وتعود الأجهزة خلفه إن وجدت. "
                   "انتظر دورة فحص أو اضغط «إعادة الفحص» في البطاقة.",
    "unreachable": "عند عودة الجهاز الأعلى يعود هذا أخضر تلقائياً وتختفي البطاقة.",
    "internet_down": "تعود حالة الإنترنت «يعمل» في أعلى اللوحة وتختفي البطاقة.",
    "port_down": "يظهر المنفذ متصلاً في تفاصيل الجهاز وتختفي البطاقة.",
    "high_cpu": "ينخفض المعالج تحت الحد في تفاصيل الجهاز ويبقى مستقراً ربع ساعة على الأقل.",
    "high_mem": "تستقر الذاكرة تحت الحد ولا تعاود الصعود المستمر.",
    "high_rtt": "يعود التأخير لقيمته المعتادة في رسم الجهاز.",
    "sfp_low": "ترتفع قراءة الاستقبال فوق الحد وتبقى مستقرة.",
    "snmp_down": "تعود قراءات SNMP (منافذ/معالج) للظهور في تفاصيل الجهاز.",
    "weak_client": "ترتفع إشارة العميل فوق ‎-75 dBm في صفحة المتصلين.",
    "source_down": "يتحدث وقت آخر مزامنة ناجحة وتختفي البطاقة، وتعود قائمة المتصلين حديثة.",
    "custom_sensor": "تعود قيمة المستشعر داخل حدودها الطبيعية.",
}

_ESCALATE = {
    "internet_down": "مزود الخدمة بعد 15 دقيقة من إعادة تشغيل الراوتر وفحص الكابل، مع رقم البلاغ.",
    "sfp_low": "فني ألياف لقياس الفقد إن لم تتحسن بعد إحكام الموصلات وتبديل SFP مطابقة.",
    "device_down": "الفني إن وصلته الكهرباء والرابط وبقي صامتاً بعد إعادة تشغيل آمنة واحدة.",
}


def _report_text(problem: Dict[str, Any]) -> str:
    where, what = problem["where"], problem["what"]
    lines = [
        "تقرير مشكلة شبكة — نبض",
        f"المشكلة: {problem['title']}",
        f"المكان: {where['name']}" + (f" ({where['ip']})" if where["ip"] else "")
        + (f" — مجموعة {where['group']}" if where.get("group") not in ("", "—") else ""),
    ]
    chain = where.get("chain") or []
    if len(chain) > 1:
        lines.append("سلسلة التبعية: " + " ← ".join(
            c["name"] + (f" [{c['port']}]" if c.get("port") else "") for c in chain))
    if where.get("affected"):
        lines.append("أجهزة متأثرة خلفه: " + "، ".join(where["affected"][:15]))
    lines.append(f"منذ: {problem['since_text']}")
    if what.get("cause"):
        conf = f" (ثقة {what['confidence']})" if what.get("confidence") else ""
        lines.append(f"السبب المرجّح: {what['cause']}{conf}")
    if what.get("evidence"):
        lines.append("الأدلة: " + "؛ ".join(what["evidence"][:6]))
    lines.append("خطوات مقترحة جرّبتها/سأجرّبها:")
    for i, s in enumerate(problem["steps"], 1):
        lines.append(f"{i}. {s['action']}")
    return "\n".join(lines)


def _problem(kind, severity, title, name, devices, *, alert=None, diagnosis=None,
             since=None, now=None, detail="", evidence_extra=None):
    now = now or time.time()
    dev = devices.get(name) or {}
    parent = str(dev.get("parent") or "")
    port = str(dev.get("parent_port") or "")
    if kind == "port_down" and alert:
        # اسم المنفذ في آخر مفتاح التنبيه: port:<device>:<port>
        port = str(alert.get("key") or "").rsplit(":", 1)[-1] or port
    diag = diagnosis or {}
    cause = str(diag.get("cause") or "")
    if not cause and alert:
        detail_txt = str(alert.get("detail") or "")
        if detail_txt.startswith("السبب المرجّح:"):
            cause = detail_txt.split("السبب المرجّح:", 1)[1].split("|")[0].strip()
    evidence = list(diag.get("evidence") or [])
    if detail and detail not in evidence:
        evidence.append(detail)
    for e in evidence_extra or []:
        if e and e not in evidence:
            evidence.append(e)
    problem = {
        "id": (alert or {}).get("key") or f"{kind}:{name}",
        "type": kind,
        "severity": severity,
        "severity_label": SEVERITY_LABEL.get(severity, severity),
        "title": title,
        "where": {
            "name": name,
            "ip": str(dev.get("ip") or (alert or {}).get("ip") or ""),
            "group": str(dev.get("group") or (alert or {}).get("group") or ""),
            "parent": parent,
            "parent_port": port,
            "chain": _chain(name, devices) if name in devices else [],
            "affected": _affected(name, devices, diag) if name in devices else [],
        },
        "what": {
            "summary": str((alert or {}).get("message") or title),
            "cause": cause,
            "code": str(diag.get("code") or ""),
            "confidence": str(diag.get("confidence") or ""),
            "score": diag.get("score"),
            "evidence": evidence,
        },
        "since": since,
        "since_text": _fmt_since(since, now),
        "duration": max(0, now - since) if since else 0,
        "acked": bool((alert or {}).get("acked")),
        "steps": _steps_for(kind, {"name": name, "parent": parent, "port": port,
                                   "code": str(diag.get("code") or "")}),
        "verify": _VERIFY.get(kind, "تختفي البطاقة من هذا المركز عند زوال المشكلة."),
        "escalate": _ESCALATE.get(kind, "الفني إن نفّذت الخطوات وبقيت المشكلة، مع تقرير هذه البطاقة."),
    }
    problem["report_text"] = _report_text(problem)
    return problem


def build_problems(alerts_payload: Optional[dict], devices: Dict[str, dict], *,
                   diagnoses: Optional[Dict[str, dict]] = None,
                   net: Optional[dict] = None,
                   snmp_states: Optional[Dict[str, dict]] = None,
                   weak_clients: Optional[List[dict]] = None,
                   source_health: Optional[Dict[str, dict]] = None,
                   now: Optional[float] = None,
                   last_check: Optional[float] = None) -> Dict[str, Any]:
    """يبني بطاقات مركز حل المشاكل من اللقطات الحالية.

    alerts_payload: مخرجات AlertService.active_alerts (فيها alerts وmaintenance).
    diagnoses: تشخيص الانقطاع المفتوح لكل جهاز {name: details} إن توفر.
    net: حالة الإنترنت {state, down_at, since, probes, probes_up}.
    snmp_states: حالة SNMP لكل جهاز {name: {ok, at, error}}.
    weak_clients: [{name, mac, ip, ap, signal, since}] إشارتهم أضعف من ‎-75.
    source_health: صحة مصادر العملاء {unifi|routeros: {ok, error, ...}}.
    """
    now = now or time.time()
    diagnoses = diagnoses or {}
    payload = alerts_payload or {}
    alerts = list(payload.get("alerts") or [])
    maintenance = {m.get("name") for m in payload.get("maintenance") or []}
    problems: List[Dict[str, Any]] = []
    alerted_names = set()

    for alert in alerts:
        kind = str(alert.get("type") or "generic")
        name = str(alert.get("name") or "")
        alerted_names.add(name)
        titles = {
            "device_down": f"الجهاز «{name}» لا يستجيب",
            "unreachable": f"لا يمكن الوصول إلى «{name}»",
            "port_down": f"منفذ متوقف على «{name}»",
            "high_cpu": f"معالج «{name}» مرتفع",
            "high_mem": f"ذاكرة «{name}» مرتفعة",
            "high_rtt": f"تأخير الاتصال بـ«{name}» مرتفع",
            "sfp_low": f"إشارة ألياف ضعيفة على «{name}»",
            "custom_sensor": f"مستشعر متجاوز حدّه على «{name}»",
        }
        problems.append(_problem(
            kind, str(alert.get("severity") or "warning"),
            titles.get(kind, str(alert.get("message") or "مشكلة شبكة")),
            name, devices, alert=alert, diagnosis=diagnoses.get(name),
            since=alert.get("since"), now=now,
            detail=str(alert.get("detail") or "")))

    # الإنترنت مقطوع: بطاقة مستقلة ما لم يكن جهاز إنترنت مراقب ساقطاً أصلاً
    # (بطاقته تغطيها بخطوات WAN) حتى لا تتكرر المشكلة نفسها مرتين.
    net = net or {}
    wan_device_down = any(
        str(d.get("kind") or "").lower() in ("internet", "isp")
        and d.get("eff") == "down" for d in devices.values())
    if net.get("state") == "down" and not wan_device_down:
        probes, up = net.get("probes") or 0, net.get("probes_up") or 0
        problems.append(_problem(
            "internet_down", "critical", "الإنترنت مقطوع", "الإنترنت / مزود الخدمة",
            devices, since=net.get("down_at") or net.get("since"), now=now,
            evidence_extra=[f"خوادم الفحص المستجيبة: {up} من {probes}"] if probes else []))

    # جهاز يعمل لكن SNMP صامت: لا قراءات منافذ/معالج رغم أنه حي.
    for name, state in (snmp_states or {}).items():
        dev = devices.get(name) or {}
        if name in maintenance or dev.get("eff") != "up":
            continue
        if not state or state.get("ok") or not state.get("at"):
            continue
        if any(p["where"]["name"] == name and p["type"] == "snmp_down" for p in problems):
            continue
        err = str(state.get("error") or "لا استجابة")
        problems.append(_problem(
            "snmp_down", "warning", f"«{name}» يعمل لكنه لا يرد على SNMP",
            name, devices, since=state.get("at"), now=now,
            evidence_extra=[f"آخر محاولة SNMP: {err}"]))

    # عملاء إشارة ضعيفة مجمّعين حسب نقطة الوصول حتى لا تغرق البطاقات.
    by_ap: Dict[str, List[dict]] = {}
    for client in weak_clients or []:
        by_ap.setdefault(str(client.get("ap") or "نقطة وصول"), []).append(client)
    for ap, clients in sorted(by_ap.items()):
        if ap in maintenance:
            continue
        names = [str(c.get("name") or c.get("mac") or "عميل") for c in clients]
        signals = [c["signal"] for c in clients
                   if isinstance(c.get("signal"), (int, float))]
        since = min((c["since"] for c in clients if c.get("since")), default=None)
        problem = _problem(
            "weak_client", "warning",
            f"إشارة لاسلكية ضعيفة عند {len(clients)} عميل على «{ap}»",
            ap, devices, since=since, now=now,
            evidence_extra=[
                "العملاء: " + "، ".join(names[:10]),
                f"أضعف إشارة: {round(min(signals))} dBm (الحد ‎-75)" if signals else "",
            ])
        problem["where"]["affected"] = names
        problem["report_text"] = _report_text(problem)
        problems.append(problem)

    # مصدر عملاء متعطل: البيانات المعروضة قديمة، فبطاقة صريحة لا صمت.
    for source, health in sorted((source_health or {}).items()):
        if not isinstance(health, dict) or health.get("ok", True):
            continue
        label = {"unifi": "UniFi", "routeros": "RouterOS"}.get(source, source)
        failures = health.get("consecutive_failures") or 0
        evidence = [str(health.get("error") or "فشل المصدر")]
        if failures:
            evidence.append(f"فشلات متتالية: {failures}")
        if health.get("last_success"):
            evidence.append("آخر مزامنة ناجحة قبل التعطل محفوظة في حالة المصدر")
        problems.append(_problem(
            "source_down", "warning",
            f"مصدر بيانات العملاء «{label}» متعطل — قائمة المتصلين قديمة",
            label, devices, since=health.get("since") or health.get("last_attempt"),
            now=now, evidence_extra=evidence))

    problems.sort(key=lambda p: (SEVERITY_ORDER.get(p["severity"], 9),
                                 -p["duration"], p["where"]["name"]))
    return {
        "ok": True,
        "at": now,
        "last_check": last_check or None,
        "healthy": not problems,
        "problems": problems,
        "counts": {
            "total": len(problems),
            "critical": sum(1 for p in problems if p["severity"] == "critical"),
            "warning": sum(1 for p in problems if p["severity"] == "warning"),
            "devices": len(devices),
            "maintenance": len(maintenance),
        },
    }
