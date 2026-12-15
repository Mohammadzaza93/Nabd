# -*- coding: utf-8 -*-
"""منطق تشخيص الانقطاعات واستعلام SNMP بعد العودة (مستخرج)."""

from __future__ import annotations

import threading


def diagnose_down(items, *, lock, devs, snmp_on, snmp_candidates, poll_device,
                  snmp_snapshot, tcp_alive, diagnose, root_cause,
                  update_incident, notify, log):
    """يشخّص سبب انقطاع جهاز. يعمل في خيط منفصل حتى لا يجمّد الفحص.

    items: قائمة (uid, name, announce_down).
    """
    with lock:
        devs_snapshot = {n: dict(d) for n, d in devs.items()}
    roots = {n: root_cause(n, devs_snapshot) for _, n, _ in items if n in devs_snapshot}
    # اجمع لقطة SNMP للأب فقط: لتحديد هل سبب الانقطاع هو بورت معيّن
    parents = {}
    if snmp_on():
        wanted = {devs_snapshot[n]["parent"] for n, root in roots.items()
                  if not root and devs_snapshot[n].get("parent") in devs_snapshot}
        allowed = {d["name"] for d in snmp_candidates()}
        for parent in wanted & allowed:
            if devs_snapshot[parent].get("raw") != "up":
                continue
            try:
                if poll_device(parent, force=True).get("ok"):
                    parents[parent] = snmp_snapshot(parent)
            except Exception as e:
                log(f"تعذر استعلام SNMP للأب {parent}: {e}")
    for uid, name, announce in items:
        if name not in devs_snapshot:
            continue
        try:
            dev = devs_snapshot[name]
            alive = None if roots.get(name) else tcp_alive(dev["ip"])
            found = diagnose(name, devs_snapshot, parents.get(dev.get("parent")), alive,
                             snmp_snapshot(name))
            update_incident(uid, found["cause"], code=found["code"],
                            confidence=found["confidence"], score=found.get("score"),
                            evidence=found["evidence"],
                            advice=found["advice"], affected=found["affected"])
            if announce:
                notify(f"\U0001F50E تشخيص {name} ({dev['ip']})\nالسبب المرجّح: {found['cause']}\n"
                       f"الثقة: {found['confidence']}\n\u2022 " + "\n\u2022 ".join(found["advice"]),
                       "device_down")
        except Exception as e:
            log(f"تعذر تشخيص {name}: {e}")


def poll_recovered(names, *, snmp_candidates, poll_device, log):
    """استعلام SNMP بعد عودة الأجهزة لتحديث اللقطات."""
    allowed = {d["name"] for d in snmp_candidates()}
    for name in names:
        if name in allowed:
            try:
                poll_device(name, force=True)
            except Exception as e:
                log(f"تعذر استعلام {name} بعد العودة: {e}")


def start_diagnosis(items, **deps):
    threading.Thread(target=diagnose_down, args=(items,), kwargs=deps, daemon=True).start()


def start_poll_recovered(names, **deps):
    threading.Thread(target=poll_recovered, args=(names,), kwargs=deps, daemon=True).start()
