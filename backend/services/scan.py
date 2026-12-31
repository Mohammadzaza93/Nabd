# -*- coding: utf-8 -*-
"""فحص الشبكة واكتشاف الأجهزة: مسح المنافذ، ARP، SNMP، وإضافة المرشحين.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from backend.config import _as_float, _as_int
from backend.cli import _valid_subnet

_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


def cmd_discover():
    disc_on = _g('RUNTIME').get_disc_on() if _g('RUNTIME') is not None else _g('DISC_ON')
    if not disc_on:
        missing = ", ".join(_g('_discover_missing')()) or "غير معروف"
        print("أكمل قسم discover.router في config.yaml أولاً. الحقول الناقصة: " + missing)
        return
    _g('DEVS').update(_g('load_devices')())
    try:
        new = _g('run_discovery')(live=False)
    except Exception as e:
        print(f"فشل الاكتشاف: {e}")
        return
    if not new:
        print("لا أجهزة جديدة.")
        return
    print(f"أُضيف {len(new)} جهاز إلى devices.csv:")
    for c in new:
        print(f"  {c['ip']:<16} {c['name']:<28} {c['kind']:<10} خلف: {c['parent'] or '-'}   [{c['group']}]")


SCAN_PORTS = (22, 23, 53, 80, 161, 443, 445, 554, 3389, 8000, 8080, 8291, 8728, 9100)
SERVICE_NAMES = {
    22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 161: "_g('SNMP')", 443: "HTTPS",
    445: "SMB", 554: "RTSP", 3389: "RDP", 8000: "Hikvision", 8080: "HTTP-Alt",
    8291: "Winbox", 8728: "RouterOS API", 9100: "Printer",
}
GROUP_BY_KIND = {
    "router": "الراوتر", "switch": "السويتشات", "mikrotik": "السويتشات",
    "camera": "الكاميرات", "dvr": "DVR", "server": "السيرفرات",
    "printer": "الطابعات", "wifi": "الواي فاي",
}


def local_subnets():
    nets = set()
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not ip.startswith("127.") and not ip.startswith("169.254."):
                nets.add(".".join(ip.split(".")[:3]) + ".0/24")
    except OSError:
        pass
    return sorted(nets)


def subnet_prefix(value):
    parts = str(value).strip().split(".")
    if len(parts) >= 3:
        return ".".join(parts[:3])
    return str(value).strip().rstrip(".")


def _normalize_scan_target(value):
    """يحوّل إدخال نطاق (CIDR أو بادئة قديمة) إلى (label, [ips])."""
    raw = str(value or "").strip()
    if not raw:
        return None, []
    # صيغة قديمة: 192.168.1 أو 192.168.1.0
    if "/" not in raw:
        prefix = subnet_prefix(raw)
        if _valid_subnet(prefix):
            label = prefix + ".0/24"
            return label, [f"{prefix}.{i}" for i in range(1, 255)]
        return None, []
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        return None, []
    if net.version != 4:
        return None, []
    # حماية من نطاقات ضخمة
    if net.num_addresses > 4096:
        net = ipaddress.ip_network(f"{net.network_address}/20", strict=False)
    hosts = [str(ip) for ip in net.hosts()]
    if not hosts and net.num_addresses == 1:
        hosts = [str(net.network_address)]
    return str(net), hosts


def _effective_subnets():
    """يعيد تسميات النطاقات الفعلية للفحص (للعرض والإعدادات)."""
    raw = _g('SCAN').get("subnets") or local_subnets()
    out = []
    seen = set()
    for item in raw:
        label, ips = _normalize_scan_target(item)
        if label and ips and label not in seen:
            out.append(label)
            seen.add(label)
    return out


def _scan_target_ips():
    raw = _g('SCAN').get("subnets") or local_subnets()
    labels, ips = [], []
    seen_label, seen_ip = set(), set()
    for item in raw:
        label, targets = _normalize_scan_target(item)
        if not label or not targets or label in seen_label:
            continue
        labels.append(label)
        seen_label.add(label)
        for ip in targets:
            if ip not in seen_ip:
                ips.append(ip)
                seen_ip.add(ip)
    return labels, ips


def _arp_table():
    """يحاول قراءة جدول ARP/Neighbor المحلي: {ip: mac}."""
    table = {}
    cmds = [["arp", "-a"]]
    if os.name != "nt":
        cmds = [["ip", "neigh"], ["arp", "-an"], ["arp", "-a"]]
    for cmd in cmds:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=10, encoding="utf-8", errors="ignore")
        except Exception:
            continue
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        for ip, mac in re.findall(
                r"(\d{1,3}(?:\.\d{1,3}){3})[^\n\r]*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})",
                out):
            norm = ":".join(mac.lower().replace("-", ":").split(":"))
            if norm != "00:00:00:00:00:00":
                table.setdefault(ip, norm)
        if table:
            return table
    return table


OUI_HINTS = {
    "00:0c:42": ("mikrotik", "MikroTik"), "08:55:31": ("mikrotik", "MikroTik"),
    "18:fd:74": ("mikrotik", "MikroTik"), "2c:c8:1b": ("mikrotik", "MikroTik"),
    "48:8f:5a": ("mikrotik", "MikroTik"), "64:d1:54": ("mikrotik", "MikroTik"),
    "b8:69:f4": ("mikrotik", "MikroTik"), "dc:2c:6e": ("mikrotik", "MikroTik"),
    "d4:ca:6d": ("mikrotik", "MikroTik"), "e4:8d:8c": ("mikrotik", "MikroTik"),
    "00:18:f6": ("dvr", "DVR"), "44:19:b6": ("dvr", "DVR"), "c0:56:e3": ("dvr", "DVR"),
    "bc:ad:28": ("dvr", "DVR"), "54:c4:15": ("camera", "Hikvision"),
    "c4:2f:90": ("camera", "Dahua"), "3c:ef:8c": ("camera", "Dahua"),
    "a4:14:37": ("camera", "Dahua"), "e0:50:8b": ("camera", "ZKTeco/Camera"),
    "00:80:f0": ("printer", "Printer"), "00:1b:a9": ("printer", "Printer"),
    "00:21:b7": ("printer", "Printer"), "3c:2a:f4": ("printer", "Printer"),
    "00:1e:58": ("camera", "D-Link/Camera"), "28:10:7b": ("camera", "D-Link/Camera"),
    "f0:7d:68": ("camera", "D-Link/Camera"), "24:5a:4c": ("switch", "Ubiquiti"),
    "74:83:c2": ("switch", "Ubiquiti"), "b4:fb:e4": ("switch", "Ubiquiti"),
    "00:27:22": ("switch", "Ubiquiti"),
}


def _vendor_from_mac(mac):
    mac = str(mac or "").lower().replace("-", ":")
    if len(mac) < 8:
        return "", ""
    prefix = ":".join(mac.split(":")[:3])
    return OUI_HINTS.get(prefix, ("", ""))


def _snmp_identity(ip, timeout=1.0):
    """يحاول قراءة sysDescr سريعاً لتحديد نوع الجهاز."""
    if not _g('SNMP_ON'):
        return "", ""
    try:
        community = str(_g('SNMP').get("community") or "public")
        port = _as_int(_g('SNMP').get("port", 161), 161, 1)
        client = _g('SNMPClient')(ip, community=community, port=port, timeout=timeout, retries=0,
                            require_v3=bool(_g('SNMP').get("require_v3", False)))
        res = client.get(["1.3.6.1.2.1.1.1.0"])
        descr = str((res or {}).get("1.3.6.1.2.1.1.1.0") or "").lower()
    except Exception:
        return "", ""
    if not descr:
        return "", ""
    if "mikrotik" in descr or "routeros" in descr:
        return "mikrotik", "_g('SNMP'): MikroTik/RouterOS"
    if "hikvision" in descr:
        return "camera", "_g('SNMP'): Hikvision"
    if "dahua" in descr:
        return "camera", "_g('SNMP'): Dahua"
    if "camera" in descr or "ipc" in descr or "nvr" in descr or "dvr" in descr:
        return "camera", "_g('SNMP'): camera/DVR"
    if "printer" in descr or "laserjet" in descr or "jetdirect" in descr:
        return "printer", "_g('SNMP'): printer"
    if "switch" in descr:
        return "switch", "_g('SNMP'): switch"
    if "router" in descr:
        return "router", "_g('SNMP'): router"
    return "", "_g('SNMP'): " + descr[:60]


def _guess_device_kind(ip, ports, mac):
    ports_set = set(ports or [])
    kind, prefix = _guess_kind(sorted(ports_set))
    reason = "المنافذ المفتوحة" if ports_set else "ظهر في الفحص (ping)"
    vendor_kind, vendor = _vendor_from_mac(mac)
    if vendor_kind:
        kind, prefix, reason = vendor_kind, vendor, f"MAC: {vendor}"
    # _g('SNMP') gives strongest identity when available
    snmp_kind, snmp_reason = _g('_snmp_identity')(ip)
    if snmp_kind:
        kind = snmp_kind
        reason = snmp_reason
        prefix = {"camera": "CAM", "printer": "Printer", "switch": "Switch",
                  "mikrotik": "MikroTik", "router": "Router", "dvr": "DVR"}.get(kind, prefix)
    elif kind == "device" and 161 in ports_set:
        # _g('SNMP') port open but no description: likely network device
        kind, prefix, reason = "switch", "Switch", "منفذ _g('SNMP') مفتوح"
    return kind, prefix, reason, vendor


def check_ports(ip, ports=None):
    ports = list(ports or SCAN_PORTS)

    def one(port):
        return port, _g('tcp_open')(ip, port, 0.7)

    with ThreadPoolExecutor(max_workers=min(16, max(1, len(ports)))) as ex:
        res = list(ex.map(one, ports))
    return [{"port": p, "service": SERVICE_NAMES.get(p, "")} for p, ok in res if ok]


def _guess_kind(ports):
    if 8291 in ports or 8728 in ports:
        return "mikrotik", "MikroTik"
    if 8000 in ports or 554 in ports:
        return "camera", "CAM"
    if 9100 in ports:
        return "printer", "Printer"
    if 3389 in ports or 445 in ports or 53 in ports:
        return "server", "Server"
    return "device", "Host"


def _group_for_kind(kind):
    return GROUP_BY_KIND.get(kind, "مكتشف")


def find_network_hosts():
    """فحص نطاقات الشبكة: _g('ping') ثم منافذ/ MAC/هوية. يرجع المراقَب والجديد معاً."""
    labels, targets = _scan_target_ips()
    local_ips = set(_g('lan_ips')())
    arp = _g('_arp_table')()
    with _g('LOCK'):
        known = {d["ip"]: d for d in _g('DEVS').values()}
        taken_names = set(_g('DEVS'))
        default_parent = next((d["name"] for d in _g('DEVS').values() if d["kind"] == "router"), "")
    targets = [ip for ip in targets if ip not in local_ips]
    with _g('SCAN_LOCK'):
        _g('SCAN_STATE').update(total=len(targets), done=0, alive=0,
                          results=[], subnets=labels, error="")

    alive = []
    if targets:
        with ThreadPoolExecutor(max_workers=max(1, min(_g('WORKERS'), 256))) as ex:
            futures = {ex.submit(_g('ping'), ip): ip for ip in targets}
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    ok, rtt = future.result()
                except Exception:
                    ok, rtt = False, None
                if ok:
                    alive.append((ip, rtt))
                with _g('SCAN_LOCK'):
                    _g('SCAN_STATE')["done"] += 1
                    _g('SCAN_STATE')["alive"] = len(alive)

    # refresh ARP after _g('ping') to catch newly seen hosts
    arp_after = _g('_arp_table')()
    arp_after.update({k: v for k, v in arp.items() if k not in arp_after})

    def probe(pair):
        ip = pair[0]
        return ip, [p for p in SCAN_PORTS if _g('tcp_open')(ip, p, 0.6)]

    port_map = {}
    if alive:
        with ThreadPoolExecutor(max_workers=min(64, max(1, len(alive)))) as ex:
            for ip, opened in ex.map(probe, alive):
                port_map[ip] = opened

    results = []
    for ip, rtt in sorted(alive, key=lambda x: [int(p) for p in x[0].split(".")]):
        ports = sorted(port_map.get(ip, []))
        mac = arp_after.get(ip) or arp.get(ip) or ""
        existing = known.get(ip)
        if existing:
            results.append({
                "ip": ip, "name": existing["name"], "kind": existing["kind"],
                "group": existing["group"], "parent": existing["parent"],
                "rtt": rtt, "ports": ports, "known": True, "mac": mac,
                "vendor": "", "reason": "مضاف مسبقاً",
            })
            continue
        kind, prefix, reason, vendor = _guess_device_kind(ip, ports, mac)
        a = ip.split(".")
        name = f"{prefix}-{a[2]}-{a[3]}"
        while name in taken_names:
            name += "_"
        taken_names.add(name)
        results.append({
            "ip": ip, "name": name, "kind": kind,
            "group": _group_for_kind(kind), "parent": default_parent,
            "rtt": rtt, "ports": ports, "known": False,
            "mac": mac, "vendor": vendor, "reason": reason,
        })
    with _g('SCAN_LOCK'):
        _g('SCAN_STATE')["results"] = results
        _g('SCAN_STATE')["finished"] = time.time()
        _g('SCAN_STATE')["subnets"] = labels
    return results


def start_scan_async(auto_add=False):
    with _g('SCAN_LOCK'):
        if _g('SCAN_STATE')["running"]:
            raise RuntimeError("جارٍ فحص الشبكة بالفعل")
        _g('SCAN_STATE').update(running=True, started=time.time(), finished=0, total=0,
                          done=0, alive=0, results=[], error="",
                          subnets=_effective_subnets())
    threading.Thread(target=_scan_worker, args=(auto_add,),
                     daemon=True, name="scan").start()


def _scan_worker(auto_add=False):
    try:
        results = find_network_hosts()
        if auto_add:
            new = [r for r in results if not r.get("known") and r.get("ports")]
            added, _ = add_scan_candidates(new)
            if added:
                for x in added:
                    _g('log_event')(time.time(), x["name"], x["ip"], "new_device")
                _g('notify')(f"🆕 اكتُشف {len(added)} جهاز من فحص الشبكة وأُضيف للمراقبة\n"
                       + "، ".join(f"{x['name']} ({x['ip']})" for x in added[:10]),
                       "new_device")
    except Exception as e:
        _g('log')(f"خطأ في فحص الشبكة: {e}")
        with _g('SCAN_LOCK'):
            _g('SCAN_STATE')["error"] = str(e)
    finally:
        with _g('SCAN_LOCK'):
            _g('SCAN_STATE')["running"] = False
            _g('SCAN_STATE')["finished"] = time.time()


def add_scan_candidates(items):
    """يضيف الأجهزة المكتشفة الجديدة، ويكتشف تغيّر IP بدل تكرار الجهاز.

    يعيد (added, skipped, changes) حيث عناصر changes هي
    {"name", "old_ip", "new_ip"} للجهاز نفسه الذي تغيّر عنوانه.
    """
    added, skipped, changes = [], 0, []
    with _g('CSV_LOCK'):
        rows, fields = _g('_read_csv_rows')()
        names = {(r.get("name") or "").strip().lower() for r in rows}
        ips = {(r.get("ip") or "").strip() for r in rows}
        by_name = {(r.get("name") or "").strip().lower(): r for r in rows}
        changed_rows = False
        with _g('LOCK'):
            names |= {n.lower() for n in _g('DEVS')}
            ips |= {d["ip"] for d in _g('DEVS').values()}
        for item in items:
            try:
                row = _g('normalize_device')(item)
            except ValueError:
                skipped += 1
                continue
            key = row["name"].lower()
            existing = by_name.get(key)
            if existing is not None and (existing.get("ip") or "").strip() != row["ip"]:
                # الجهاز نفسه بعنوان جديد: حدّث العنوان بدل إضافة نسخة مكررة
                old_ip = (existing.get("ip") or "").strip()
                changes.append({"name": row["name"], "old_ip": old_ip,
                                "new_ip": row["ip"]})
                ips.discard(old_ip)
                existing["ip"] = row["ip"]
                ips.add(row["ip"])
                changed_rows = True
                continue
            if key in names or row["ip"] in ips:
                skipped += 1
                continue
            rows.append(row)
            by_name[key] = row
            names.add(key)
            ips.add(row["ip"])
            added.append(row)
        if added or changed_rows:
            _g('_write_csv_rows')(rows, fields)
    if added:
        with _g('LOCK'):
            for row in added:
                _g('DEVS')[row["name"]] = _g('make_dev')(row)
    if changes:
        with _g('LOCK'):
            for ch in changes:
                if ch["name"] in _g('DEVS'):
                    _g('DEVS')[ch["name"]]["ip"] = ch["new_ip"]
    return added, skipped, changes


def run_scan(live=True):
    """فحص ذاتي: يرجع/يضيف الأجهزة الجديدة التي لها منافذ مفتوحة."""
    results = find_network_hosts()
    new = [r for r in results if not r.get("known") and r.get("ports")]
    skipped = sum(1 for r in results if not r.get("known") and not r.get("ports"))
    if not live:
        return new, skipped
    added, _, changes = add_scan_candidates(new)
    for ch in changes:
        _g('log_event')(time.time(), ch["name"], ch["new_ip"], "ip_change")
    return added, skipped


def scan_loop():
    time.sleep(30)
    last = 0.0
    while True:
        try:
            mins = _as_float(_g('SCAN').get("auto_minutes", 0), 0)
            if mins > 0 and (last == 0 or time.time() - last >= mins * 60):
                last = time.time()
                with _g('SCAN_LOCK'):
                    busy = _g('SCAN_STATE')["running"]
                if not busy:
                    try:
                        start_scan_async(auto_add=True)
                    except RuntimeError:
                        pass
        except Exception as e:
            _g('log')(f"خطأ في الفحص الذاتي: {e}")
        time.sleep(15)


def cmd_scan():
    _g('DEVS').update(_g('load_devices')())
    nets = [subnet_prefix(x) for x in (_g('SCAN').get("subnets") or local_subnets())]
    print("الشبكات المفحوصة:", ", ".join(f"{n}.0/24" for n in nets), "(قد يستغرق دقيقة أو أكثر)")
    try:
        new, skipped = run_scan(live=False)
    except Exception as e:
        print(f"فشل الفحص: {e}")
        return
    print(f"وُجد {len(new)} جهاز جديد أُضيف إلى devices.csv (وتم تجاهل {skipped} جهاز يستجيب لـ _g('ping') فقط):")
    for c in new:
        print(f"  {c['ip']:<16} {c['name']:<22} {c['kind']:<10} [{c['group']}]")
