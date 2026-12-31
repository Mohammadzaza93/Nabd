# -*- coding: utf-8 -*-
"""أمن الشبكة: تعارض IP، MAC جديدة، وأجهزة في شبكات حساسة.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). الحالة والتبعيات المتغيرة وقت
التشغيل تُحقن عبر configure() كدوال تُقرأ عند كل استدعاء.
"""
import ipaddress
import time

from backend.config import _as_int

_DEPS = {}


def configure(*, get_state, get_cfg, get_devs, get_disc, get_disc_on,
              get_lock, db_exec, log, log_event, notify, valid_ip,
              arp_table):
    _DEPS.update(get_state=get_state, get_cfg=get_cfg, get_devs=get_devs,
                 get_disc=get_disc, get_disc_on=get_disc_on,
                 get_lock=get_lock, db_exec=db_exec, log=log,
                 log_event=log_event, notify=notify, valid_ip=valid_ip,
                 arp_table=arp_table)


def _state():
    return _DEPS["get_state"]()


def _get_cfg():
    return _DEPS["get_cfg"]()


def _get_devs():
    return _DEPS["get_devs"]()


def _get_disc():
    return _DEPS["get_disc"]()


def _get_disc_on():
    return _DEPS["get_disc_on"]()


def _get_lock():
    return _DEPS["get_lock"]()


def _db_exec():
    return _DEPS["db_exec"]()


def _log():
    return _DEPS["log"]()


def _log_event():
    return _DEPS["log_event"]()


def _notify():
    return _DEPS["notify"]()


def _valid_ip():
    return _DEPS["valid_ip"]()


def _arp_table():
    return _DEPS["arp_table"]()


def _mac_norm(value):
    return str(value or "").strip().lower().replace("-", ":")


def _in_sensitive_subnet(ip, subnets):
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    for raw in subnets or []:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        if addr in net:
            return True
    return False


def security_findings():
    now = time.time()
    out = []
    for item in (_state().get("findings") or []):
        it = dict(item)
        it["duration"] = max(0, now - float(it.get("since") or now))
        out.append(it)
    return out


def check_network_security(force=False):
    """كشف تعارض IP وظهور MAC جديد في نطاق حساس (يعتمد على ARP/RouterOS عند توفره)."""
    sec = (_get_cfg().get("security") or {}) if isinstance(_get_cfg(), dict) else {}
    if not sec.get("enabled", True):
        _state()["findings"] = []
        return []
    now = time.time()
    cooldown = _as_int(sec.get("cooldown_minutes", 30), 30, 1) * 60
    if not force and now - float(_state().get("last") or 0) < 60:
        return security_findings()
    _state()["last"] = now

    observations = []  # (ip, mac, source)
    # مصدر 1: RouterOS ARP/DHCP leases (أفضل مصدر)
    if _get_disc_on():
        try:
            import discover as _discover
            data = _discover.fetch(_get_disc())
            for row in (data or {}).get("arp", []):
                ip = str(row.get("address") or row.get("ip") or "").strip()
                mac = _mac_norm(row.get("mac-address") or row.get("mac"))
                if _valid_ip()(ip) and mac:
                    observations.append((ip, mac, "router-arp"))
            for row in (data or {}).get("leases", []):
                ip = str(row.get("address") or row.get("active-address") or "").strip()
                mac = _mac_norm(row.get("mac-address") or row.get("mac"))
                if _valid_ip()(ip) and mac:
                    observations.append((ip, mac, "dhcp-lease"))
        except Exception as e:
            _log()(f"فحص أمني: تعذر قراءة ARP من الراوتر: {e}")

    # مصدر 2: جدول ARP المحلي (على الأقل يعطي رؤية محلية)
    try:
        for ip, mac in (_arp_table()() or {}).items():
            mac = _mac_norm(mac)
            if _valid_ip()(ip) and mac:
                observations.append((ip, mac, "local-arp"))
    except Exception:
        pass

    # MACs معروفة/مسموحة
    known_macs = {_mac_norm(m) for m in (sec.get("ignore_macs") or []) if _mac_norm(m)}
    try:
        for r in _db_exec()("SELECT mac FROM known_macs WHERE known=1"):
            if r and r[0]:
                known_macs.add(_mac_norm(r[0]))
    except Exception:
        pass
    try:
        for r in _db_exec()("SELECT mac FROM wifi_clients"):
            if r and r[0]:
                known_macs.add(_mac_norm(r[0]))
    except Exception:
        pass
    # أي MAC شوهد سابقاً في الأجهزة المكتشفة/الأرصدة؟ لا يوجد حقل mac في CSV حالياً.
    # نعتبر أسماء الأجهزة المعروفة "مسموحة" حسب IP فقط أدناه.

    with _get_lock():
        devs = [dict(d) for d in _get_devs().values()]
    known_ips = {d.get("ip") for d in devs if _valid_ip()(d.get("ip", ""))}
    ip_to_name = {d.get("ip"): d.get("name") for d in devs if _valid_ip()(d.get("ip", ""))}

    # تجميع IP -> MACs
    ip_macs = {}
    for ip, mac, _source in observations:
        ip_macs.setdefault(ip, set()).add(mac)

    findings = []
    conflicts = _state().setdefault("conflicts", {})
    new_macs = _state().setdefault("new_macs", {})
    bindings = _state().setdefault("bindings", {})  # ip -> {mac,last_seen}
    sensitive = sec.get("sensitive_subnets") or []

    # تعارض IP: أكثر من MAC لنفس IP
    if sec.get("alert_ip_conflict", True):
        for ip, macs in sorted(ip_macs.items()):
            if len(macs) < 2:
                # إذا IP معروف لجهاز لكن MAC مختلف تماماً ولم نعرف MAC الجهاز، لا نحكم بتعارض
                continue
            key = "ip_conflict:" + ip
            mac_list = ", ".join(sorted(macs))
            first = conflicts.get(key, now)
            conflicts[key] = first
            msg = f"تعارض IP محتمل: {ip} يستخدم أكثر من MAC"
            detail = f"MACs: {mac_list}" + (f" | الجهاز المعروف: {ip_to_name.get(ip)}" if ip_to_name.get(ip) else "")
            findings.append({"key": key, "type": "ip_conflict", "severity": "critical",
                             "name": ip_to_name.get(ip) or ip, "ip": ip,
                             "group": "أمن الشبكة", "message": msg, "detail": detail,
                             "since": first})
            last_n = float(new_macs.get(key + ":notify") or 0)
            if now - last_n >= cooldown:
                _notify()(f"🛡️ {msg}\n{detail}", "security")
                _log_event()(now, ip_to_name.get(ip) or ip, ip, "ip_conflict")
                new_macs[key + ":notify"] = now

    # تغيّر ربط IP->MAC لجهاز معروف أو ضمن نطاق حساس (اشتباه ARP spoofing / تغيير جهاز)
    if sec.get("alert_mac_change", True):
        for ip, macs in sorted(ip_macs.items()):
            if len(macs) != 1:
                continue
            mac = next(iter(macs))
            prev = bindings.get(ip) or {}
            prev_mac = _mac_norm(prev.get("mac"))
            is_sensitive = _in_sensitive_subnet(ip, sensitive)
            is_known_ip = ip in known_ips
            if prev_mac and prev_mac != mac and (is_sensitive or is_known_ip):
                key = "mac_change:" + ip
                first = conflicts.get(key, now)
                conflicts[key] = first
                msg = f"تغيّر MAC المرتبط بعنوان حساس: {ip}"
                detail = f"السابق: {prev_mac} | الحالي: {mac}" + (f" | الجهاز المعروف: {ip_to_name.get(ip)}" if ip_to_name.get(ip) else "")
                findings.append({"key": key, "type": "mac_change", "severity": "critical",
                                 "name": ip_to_name.get(ip) or ip, "ip": ip,
                                 "group": "أمن الشبكة", "message": msg, "detail": detail,
                                 "since": first})
                last_n = float(new_macs.get(key + ":notify") or 0)
                if now - last_n >= cooldown:
                    _notify()(f"🛡️ {msg}\n{detail}", "security")
                    _log_event()(now, ip_to_name.get(ip) or ip, ip, "mac_change")
                    new_macs[key + ":notify"] = now
            # تعلم الربط الحالي (بعد التقييم)
            bindings[ip] = {"mac": mac, "last_seen": now}

    # MAC جديد في نطاق حساس
    if sec.get("alert_new_mac", True) and sensitive:
        for ip, mac, source in observations:
            if not _in_sensitive_subnet(ip, sensitive):
                continue
            if mac in known_macs:
                continue
            # إذا IP نفسه جهاز معروف بالمراقبة، تجاهل (قد يكون MAC غير معروف لدينا لكن الجهاز مسجل)
            if ip in known_ips:
                continue
            key = "new_mac:" + mac
            first = new_macs.get(key, now)
            new_macs[key] = first
            findings.append({"key": key, "type": "new_mac", "severity": "warning",
                             "name": ip, "ip": ip, "group": "أمن الشبكة",
                             "message": f"جهاز/عنوان MAC جديد في نطاق حساس: {ip}",
                             "detail": f"MAC: {mac} | المصدر: {source} | النطاق حساس",
                             "since": first})
            last_n = float(new_macs.get(key + ":notify") or 0)
            if now - last_n >= cooldown:
                _notify()(f"🛡️ جهاز جديد غير معروف في نطاق حساس\nIP: {ip}\nMAC: {mac}\nالمصدر: {source}", "security")
                _log_event()(now, ip, ip, "new_mac")
                new_macs[key + ":notify"] = now

    # تنظيف حالات لم تعد موجودة
    active_keys = {f["key"] for f in findings}
    for k in list(conflicts.keys()):
        if k not in active_keys:
            conflicts.pop(k, None)

    _state()["findings"] = findings
    return findings
