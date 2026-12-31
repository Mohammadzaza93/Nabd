# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تشغيل الاكتشاف وتصنيف الأجهزة وإضافتها للجرد.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). تُنفَّذ شيفرتها بفضاء أسماء
nabd نفسه عبر configure(namespace=...) حتى تقرأ الحالة الحية دائماً.
"""
import types

_NAMESPACE = None


def configure(*, namespace):
    global _NAMESPACE
    _NAMESPACE = namespace

def _bind(impl):
    """يربط شيفرة التنفيذ بفضاء أسماء nabd مع الحفاظ على القيم الافتراضية."""
    fn = types.FunctionType(impl.__code__, _NAMESPACE(), impl.__name__,
                            impl.__defaults__)
    fn.__kwdefaults__ = impl.__kwdefaults__
    return fn



def run_discovery(*args, **kwargs):
    fn = _bind(_run_discovery_impl)
    return fn(*args, **kwargs)


def classify(*args, **kwargs):
    fn = _bind(_classify_impl)
    return fn(*args, **kwargs)


def append_csv(*args, **kwargs):
    fn = _bind(_append_csv_impl)
    return fn(*args, **kwargs)


def _run_discovery_impl(live=True):
    try:
        import discover
    except ImportError as e:
        log(f"الاكتشاف غير متاح (ثبّت librouteros): {e}")
        return []
    with LOCK:
        known = [{"name": d["name"], "ip": d["ip"], "kind": d["kind"]} for d in DEVS.values()]
    data = discover.fetch(DISC)
    new = discover.candidates(data, known, DISC)[: _as_int(DISC.get("max_new_per_run", 400), 400, 1)]
    if not new:
        return []
    with ThreadPoolExecutor(max_workers=min(32, len(new))) as ex:
        kinds = list(ex.map(lambda c: classify(c["ip"]) if c["kind"] == "device" else c["kind"], new))
    for c, k in zip(new, kinds, strict=False):
        c["kind"] = k
    append_csv(new)
    if live:
        with LOCK:
            for c in new:
                DEVS[c["name"]] = make_dev(c)
    return new


def _classify_impl(ip):
    try:
        community = str(SNMP.get("community") or "public")
        client = SNMPClient(ip, community, port=_as_int(SNMP.get("port", 161), 161, 1),
                            timeout=0.9, retries=0,
                            require_v3=bool(SNMP.get("require_v3", False)))
        vals = client.get([SYS_OIDS["descr"], SYS_OIDS["objectid"]])
        client.close()
        vendor = _detect_vendor(vals.get(SYS_OIDS["descr"]), vals.get(SYS_OIDS["objectid"]))
        if vendor == "mikrotik":
            return "mikrotik"
        if vendor == "ubiquiti":
            return "wifi"
    except (SNMPError, OSError, ValueError):
        pass
    if tcp_open(ip, 8291) or tcp_open(ip, 8728):
        return "mikrotik"
    if tcp_open(ip, 8000):
        return "hikvision"
    return "device"


def _append_csv_impl(rows):
    with CSV_LOCK:
        existed = os.path.exists(DEVICES_PATH)
        size = os.path.getsize(DEVICES_PATH) if existed else 0
        with open(DEVICES_PATH, "a", encoding="utf-8-sig", newline="") as f:
            if size == 0:
                f.write("name,ip,kind,parent,group,snmp,snmp_community,profile\n")
            else:
                with open(DEVICES_PATH, "rb") as fb:
                    fb.seek(-1, os.SEEK_END)
                    if fb.read(1) not in (b"\n", b"\r"):
                        f.write("\n")
            w = csv.writer(f, lineterminator="\n")
            for c in rows:
                w.writerow([c["name"], c["ip"], c["kind"], c["parent"], c["group"],
                            c.get("snmp", ""), c.get("snmp_community", ""),
                            c.get("profile", "auto")])
