# -*- coding: utf-8 -*-
"""مزامنة عملاء Wi-Fi من RouterOS وUniFi.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
import time

from backend.config import _as_float
from backend.services.network_security import _mac_norm

_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


LAST_ROS_WIFI = {"at": 0.0}
LAST_UNIFI_WIFI = {"at": 0.0}


def routeros_wifi_sync():
    """يجلب عملاء الواي فاي من راوتر MikroTik ويحفظهم، مع صحة مصدر صريحة."""
    disc_on = _g('RUNTIME').get_disc_on() if _g('RUNTIME') is not None else _g('DISC_ON')
    if not disc_on:
        _g('_source_health_update')("routeros", {"ok": True, "disabled": True,
                                           "clients": []}, interval=600)
        return 0
    host = str((_g('DISC').get("router") or {}).get("host") or "")
    with _g('LOCK'):
        ap = next((d["name"] for d in _g('DEVS').values() if d["ip"] == host), None)
    if not ap:
        _g('_source_health_update')("routeros", {
            "ok": False, "clients": [], "error_code": "routeros_no_ap",
            "error": "لا جهاز مراقَب بعنوان راوتر الاكتشاف لربط عملاء RouterOS به"},
            interval=600)
        return 0
    discover = _g('discover')
    result = discover.fetch_wifi_clients_result(_g('DISC'))
    if not result.get("ok"):
        _g('_source_health_update')("routeros", result, interval=600, aps=[ap])
        return 0
    items = result.get("clients") or []
    names = {}
    names_error = ""
    try:
        names = discover.fetch_names(_g('DISC'))
    except Exception as exc:
        names_error = f"تعذر جلب أسماء/عناوين DHCP ({type(exc).__name__})"
    wifi = [{"kind": "client", "mac": x["mac"], "name": "",
             "ssid": x.get("ssid") or x.get("interface") or "",
             "signal": x.get("signal"), "noise": None, "snr": None,
             "tx_rate": x.get("tx_rate"), "rx_rate": x.get("rx_rate"),
             "ccq": None, "freq": None, "band": "", "ip": "", "uptime": None,
             "tx_bytes": None, "rx_bytes": None, "source": "routeros"}
            for x in items]
    arp = {mac: (info or {}).get("ip") for mac, info in (names or {}).items()}
    # فراغ مشروع يحدّث الغائبين؛ بيانات جزئية تحدّث الحاضرين فقط.
    _g('track_wifi')(ap, wifi, arp, time.time(),
               mark_gone=not result.get("partial") and not names_error)
    if names_error:
        result = dict(result, partial=True,
                      error=(result.get("error") or names_error))
    _g('_source_health_update')("routeros", result, interval=600,
                          matched=len(wifi), aps=[ap])
    return len(wifi)


def unifi_wifi_sync():
    """يجلب عملاء UniFi ويحدّثهم، مع تمييز الفشل عن الفراغ المشروع."""
    unifi = _g('CFG').get("unifi") if isinstance(_g('CFG'), dict) else None
    interval = _as_float((unifi or {}).get("sync_minutes", 10), 10, 1) * 60
    if not isinstance(unifi, dict) or not unifi.get("enabled"):
        _g('_source_health_update')("unifi", {"ok": True, "disabled": True,
                                        "clients": []}, interval=interval)
        return 0
    discover = _g('discover')

    result = discover.fetch_unifi_clients_result(_g('CFG'))
    if not result.get("ok"):
        _g('_source_health_update')("unifi", result, interval=interval)
        return 0
    items = result.get("clients") or []
    with _g('LOCK'):
        by_name = {str(d.get("name") or "").strip().lower(): name
                   for name, d in _g('DEVS').items() if d.get("name")}
        by_mac = {_mac_norm(d.get("mac")): name for name, d in _g('DEVS').items()
                  if _mac_norm(d.get("mac"))}
    grouped = {}
    unmatched = 0
    for item in items:
        hint = str(item.get("ap") or "").strip()
        ap = by_name.get(hint.lower()) or by_mac.get(_mac_norm(hint))
        if not ap:
            unmatched += 1
            continue
        grouped.setdefault(ap, []).append(item)
    total = 0
    now = time.time()
    for ap, clients in grouped.items():
        wifi = [{
            "kind": "client", "mac": x["mac"], "name": x.get("name") or "",
            "ip": x.get("ip") or "", "ssid": x.get("ssid") or "",
            "signal": x.get("signal"), "noise": None, "snr": None,
            "tx_rate": x.get("tx_rate"), "rx_rate": x.get("rx_rate"),
            "ccq": None, "freq": None, "band": "", "uptime": x.get("uptime"),
            "tx_bytes": None, "rx_bytes": None, "source": "unifi",
        } for x in clients]
        arp = {x["mac"]: x.get("ip") or "" for x in clients}
        _g('track_wifi')(ap, wifi, arp, now)
        total += len(wifi)
    # نقطة فرغت تماماً: حدّث غائبيها بدل تجميدهم «متصلين» للأبد.
    known_aps = (_g('SOURCE_HEALTH').get("unifi") or {}).get("aps") or []
    for ap in known_aps:
        if ap not in grouped and ap in _g('DEVS'):
            _g('track_wifi')(ap, [], {}, now)
    _g('_source_health_update')("unifi", result, interval=interval,
                          matched=total, unmatched=unmatched,
                          aps=list(grouped))
    return total
