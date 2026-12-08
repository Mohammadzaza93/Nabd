# -*- coding: utf-8 -*-
"""تشخيص سبب الانقطاع من الأدلة المتاحة. دوال نقية بلا شبكة ولا قاعدة بيانات.

النتيجة «سبب مرجّح» مع درجة ثقة: المراقبة من الخارج لا تستطيع الجزم دائماً.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

CONFIDENCE = {"high": "مرتفعة", "medium": "متوسطة", "low": "منخفضة"}
# درجة رقمية 0-100 مشتقة من مستوى الثقة + عدد الأدلة (تبقى تقديرية دائماً)
CONFIDENCE_SCORE = {"high": 85, "medium": 60, "low": 30}


def find_port(interfaces: List[dict], port: str, child_name: str) -> Optional[dict]:
    """منفذ الأب المتصل بالجهاز: بالاسم المحدد، وإلا بوصف يذكر اسم الجهاز."""
    wanted = (port or "").strip().lower()
    if wanted:
        for key in ("name", "descr", "alias"):
            for row in interfaces:
                if str(row.get(key) or "").strip().lower() == wanted:
                    return row
        return None
    name = (child_name or "").strip().lower()
    if not name:
        return None
    pattern = re.compile(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])")
    hits = [r for r in interfaces if pattern.search(str(r.get("alias") or "").lower())]
    return hits[0] if len(hits) == 1 else None


def root_cause(name: str, devices: Dict[str, dict]) -> Optional[str]:
    """أعلى جهاز متوقف في سلسلة «يتبع»."""
    seen, found = {name}, None
    parent = (devices.get(name) or {}).get("parent")
    while parent and parent in devices and parent not in seen:
        seen.add(parent)
        if devices[parent].get("raw") == "down":
            found = parent
        parent = devices[parent].get("parent")
    return found


def descendants(name: str, devices: Dict[str, dict]) -> List[str]:
    out, queue, seen = [], [name], {name}
    while queue:
        current = queue.pop(0)
        for child, row in devices.items():
            if row.get("parent") == current and child not in seen:
                seen.add(child)
                out.append(child)
                queue.append(child)
    return out


def diagnose(name: str, devices: Dict[str, dict], parent_snmp: Optional[dict] = None,
             tcp_open: Optional[int] = None, last_snmp: Optional[dict] = None) -> Dict[str, Any]:
    """يعيد {code, cause, confidence, evidence, advice, affected}.

    tcp_open: رقم منفذ TCP ردّ على الاتصال (قبولاً أو رفضاً)، أو None.
    parent_snmp: قراءة SNMP حديثة وناجحة للجهاز الأب، أو None.
    """
    dev = devices[name]
    parent = dev.get("parent") or ""
    affected = [n for n in descendants(name, devices) if devices[n].get("raw") == "down"]
    evidence: List[str] = []

    def result(code, cause, confidence, advice):
        score = CONFIDENCE_SCORE[confidence]
        if len(evidence) >= 2:
            score = min(95, score + 5)   # أدلة متعددة ترفع الثقة قليلاً
        return {"code": code, "cause": cause, "confidence": CONFIDENCE[confidence],
                "score": score, "evidence": evidence, "advice": advice,
                "affected": affected}

    # أدلة من آخر قراءة للجهاز نفسه قبل انقطاعه
    if last_snmp:
        if last_snmp.get("cpu") is not None:
            evidence.append(f"آخر قراءة للمعالج: {round(last_snmp['cpu'])}%")
        if (last_snmp.get("mem") or {}).get("pct") is not None:
            evidence.append(f"آخر قراءة للذاكرة: {last_snmp['mem']['pct']}%")
        if last_snmp.get("temp") is not None:
            evidence.append(f"آخر حرارة مسجلة: {round(last_snmp['temp'])}°")
    if affected:
        evidence.append("أجهزة خلفه لا ترد: " + "، ".join(affected[:15]))

    root = root_cause(name, devices)
    if root:
        evidence.insert(0, f"الجهاز الأعلى «{root}» لا يرد على ping")
        return result("upstream", f"انقطاع الجهاز الأعلى «{root}»", "high",
                      [f"ابدأ بإصلاح «{root}»؛ بقية الأجهزة خلفه قد تعود تلقائياً"])

    if tcp_open is not None:
        evidence.insert(0, f"لا رد على ping لكن منفذ TCP {tcp_open} يستجيب")
        return result("icmp_only", "الجهاز يعمل لكنه لا يرد على ping", "high",
                      ["تحقق من جدار الحماية أو إعداد ICMP على الجهاز",
                       "قد يكون المعالج مثقلاً فيهمل طلبات ping"])

    if parent and parent_snmp:
        row = find_port(parent_snmp.get("interfaces") or [],
                        dev.get("parent_port") or "", name)
        if row:
            port = row.get("name")
            if row.get("admin") == 2:
                evidence.insert(0, f"المنفذ {port} على «{parent}» معطّل إدارياً")
                return result("port_disabled", f"المنفذ {port} على «{parent}» معطّل", "high",
                              [f"فعّل المنفذ {port} من إعدادات «{parent}»"])
            if row.get("oper") != 1:
                evidence.insert(0, f"المنفذ {port} على «{parent}» بلا رابط (Link down)")
                return result("link_down", f"انقطاع الرابط على المنفذ {port} في «{parent}»",
                              "high", ["تحقق من كهرباء الجهاز أو مزود PoE",
                                       "تحقق من الكابل وطرفيه"])
            errors = (row.get("in_errors") or 0) + (row.get("out_errors") or 0)
            evidence.insert(0, f"المنفذ {port} على «{parent}» متصل (Link up)")
            if errors:
                evidence.insert(1, f"أخطاء مسجلة على المنفذ: {errors}")
            return result("device_hang", "الرابط متصل لكن الجهاز لا يرد", "medium",
                          ["أعد تشغيل الجهاز", "تأكد أن عنوان IP لم يتغير أو يتكرر"])

    siblings = [n for n, r in devices.items() if parent and r.get("parent") == parent]
    if len(siblings) >= 2 and all(devices[n].get("raw") == "down" for n in siblings):
        evidence.insert(0, f"كل الأجهزة التابعة لـ«{parent}» توقفت ({len(siblings)}) وهو يعمل")
        return result("segment", f"مشكلة مشتركة خلف «{parent}»: كهرباء الموقع أو الوصلة",
                      "medium", ["تحقق من كهرباء الموقع", f"افحص منافذ «{parent}» والكابلات"])

    group = dev.get("group")
    peers = [n for n, r in devices.items() if r.get("group") == group]
    if len(peers) >= 3 and all(devices[n].get("raw") == "down" for n in peers):
        evidence.insert(0, f"كل أجهزة مجموعة «{group}» متوقفة ({len(peers)})")
        return result("group", f"انقطاع يشمل مجموعة «{group}» كاملة", "medium",
                      ["تحقق من كهرباء المكان والوصلة المغذية له"])

    if dev.get("kind") in ("internet", "isp"):
        return result("wan", "انقطاع في الاتصال الخارجي أو لدى المزود", "medium",
                      ["تحقق من الراوتر ووصلة المزود"])

    evidence.insert(0, "لا رد على ping ولا على منافذ TCP الشائعة")
    advice = ["تحقق من الكهرباء ثم الكابل أو الإشارة اللاسلكية"]
    if parent:
        advice.append(f"للتشخيص الأدق حدّد منفذ الجهاز على «{parent}» وفعّل SNMP عليه")
    else:
        advice.append("للتشخيص الأدق حدّد «يتبع» ومنفذ الأب لهذا الجهاز")
    return result("no_response", "الجهاز مطفأ أو مفصول عن الشبكة", "low", advice)
