# -*- coding: utf-8 -*-
"""اكتشاف تلقائي للأجهزة من راوتر مايكروتك عبر RouterOS API.

الفكرة:
  1) جدول ARP يحوي كل جهاز تكلّم مع الراوتر (عنوان IP + MAC).
  2) نستبعد الأجهزة التي أخذت عنوانها من DHCP ديناميكياً (هواتف وحواسيب الموظفين)،
     فيبقى الأجهزة ذات العنوان الثابت: DVR وكاميرات وسويتشات وسيرفرات.
  3) جدول bridge host يخبرنا على أي منفذ فيزيائي تعلّم الراوتر كل MAC،
     وتعليق المنفذ (مثل "To SW3 172.16.0.3") يخبرنا أي سويتش هو الأب.
  4) جدول ip neighbor (MNDP/LLDP) يكشف السويتشات المجاورة.

ملاحظة: إصدارات librouteros المختلفة ترجع القيم المنطقية إما bool أو نصاً
("true"/"false"/"yes"/"no")، ولذلك نستخدم _bool للتعامل مع الحالتين.
"""
import ipaddress
import os
import re

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class SourceError(Exception):
    """فشل مصدر بيانات (لا فراغ مشروع) مع رمز معقّم بلا أسرار."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _bool(value, default=False):
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("true", "yes", "on", "1", "enabled")


def _mac(value):
    return str(value or "").strip().upper()


def _safe(value):
    return re.sub(r'[,"\r\n]', " ", str(value or "")).strip()


def _valid_ip(value):
    try:
        ipaddress.IPv4Address(str(value))
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def fetch(cfg):
    from librouteros import connect

    router = cfg.get("router") or {}
    api = connect(
        username=router["user"],
        password=str(router["password"]),
        host=router["host"],
        port=int(router.get("port", 8728)),
        timeout=15,
    )
    try:
        errors = []

        def query(*path):
            try:
                return [dict(x) for x in api.path(*path)]
            except Exception:
                errors.append("/".join(path))
                return []

        data = {
            "arp": query("ip", "arp"),
            "hosts": query("interface", "bridge", "host"),
            "leases": query("ip", "dhcp-server", "lease"),
            "eth": query("interface", "ethernet"),
            "vlan": query("interface", "vlan"),
            "neigh": query("ip", "neighbor"),
        }
        # بيانات جزئية لا تُعامل كاملة بصمت: أسماء الجداول الفاشلة ظاهرة.
        data["_errors"] = errors
        data["_partial"] = bool(errors)
        return data
    finally:
        try:
            api.close()
        except Exception:
            pass


def fetch_names(cfg):
    """جدولا ARP و DHCP فقط: لمعرفة عنوان واسم كل MAC متصل لاسلكياً."""
    from librouteros import connect

    router = cfg.get("router") or {}
    api = connect(username=router["user"], password=str(router["password"]),
                  host=router["host"], port=int(router.get("port", 8728)), timeout=10)
    try:
        names = {}
        for path in (("ip", "arp"), ("ip", "dhcp-server", "lease")):
            for row in api.path(*path):
                mac = _mac(row.get("mac-address"))
                if not mac:
                    continue
                item = names.setdefault(mac.lower(), {"ip": "", "name": ""})
                ip = str(row.get("active-address") or row.get("address") or "")
                if _valid_ip(ip):
                    item["ip"] = ip
                label = str(row.get("comment") or row.get("host-name") or "").strip()
                if label:
                    item["name"] = label
        return names
    finally:
        try:
            api.close()
        except Exception:
            pass


SIGNAL_RE = re.compile(r"-?\d+(?:\.\d+)?")


def _num_text(value):
    """أول رقم داخل نص مثل -62dBm@6Mbps أو 54Mbps."""
    match = SIGNAL_RE.search(str(value or ""))
    return float(match.group(0)) if match else None


def _fetch_wifi_clients_inner(cfg):
    """عملاء الواي فاي المسجلون على راوتر MikroTik عبر RouterOS API.

    يدعم RouterOS 6 (حزمة wireless) وRouterOS 7 (حزمة wifi) ويعيد
    [{mac, interface, ssid, signal, tx_rate, rx_rate, uptime}].
    """
    from librouteros import connect

    router = cfg.get("router") or {}
    api = connect(username=router["user"], password=str(router["password"]),
                  host=router["host"], port=int(router.get("port", 8728)), timeout=10)
    try:
        out = []
        seen = set()
        errors = []
        for path in (("interface", "wireless", "registration-table"),
                     ("interface", "wifi", "registration-table")):
            try:
                rows = [dict(x) for x in api.path(*path)]
            except Exception:
                errors.append("/".join(path))
                continue   # الحزمة غير موجودة في هذا الإصدار
            for row in rows:
                mac = _mac(row.get("mac-address"))
                if not mac or mac.lower() in seen:
                    continue
                seen.add(mac.lower())
                out.append({
                    "mac": mac.lower(),
                    "interface": str(row.get("interface") or ""),
                    "ssid": str(row.get("ssid") or ""),
                    "signal": _num_text(row.get("signal-strength") or row.get("signal")),
                    "tx_rate": _num_text(row.get("tx-rate")),
                    "rx_rate": _num_text(row.get("rx-rate")),
                    "uptime": str(row.get("uptime") or ""),
                })
        return out, errors
    finally:
        try:
            api.close()
        except Exception:
            pass


def fetch_wifi_clients_result(cfg):
    """نتيجة مهيكلة: فشل اتصال ≠ فراغ، وفشل جدول = بيانات جزئية ظاهرة."""
    try:
        clients, errors = _fetch_wifi_clients_inner(cfg)
    except Exception as exc:
        return {"ok": False, "clients": [], "partial": False,
                "error_code": "routeros_connect",
                "error": f"تعذر الاتصال بـ RouterOS API ({type(exc).__name__})"}
    if len(errors) >= 2:
        return {"ok": False, "clients": [], "partial": True,
                "error_code": "routeros_tables",
                "error": "تعذرت قراءة جدولي عملاء الواي فاي في RouterOS"}
    return {"ok": True, "clients": clients, "partial": bool(errors),
            "error_code": "routeros_partial" if errors else "",
            "error": ("جدول واي فاي واحد غير متاح (حزمة الإصدار الآخر غالباً)"
                      if errors else "")}


def fetch_wifi_clients(cfg):
    return fetch_wifi_clients_result(cfg)["clients"]


def _fetch_unifi_clients_inner(cfg):
    """يجلب عملاء UniFi عبر واجهة Network Application بصيغة موحّدة.

    الإعداد اختياري تحت ``cfg['unifi']``. يدعم API Key عبر ``api_key`` أو
    تسجيل الدخول المحلي عبر ``user``/``password``. لا يُعطّل التحقق من TLS
    افتراضياً، ولا يسجل بيانات الاعتماد، ويعيد قائمة فارغة عند فشل المصدر
    حتى لا يوقف دورة المراقبة الأساسية.
    """
    import requests

    unifi = cfg.get("unifi") or {}
    if not isinstance(unifi, dict) or not _bool(unifi.get("enabled"), default=False):
        raise SourceError("disabled", "مصدر UniFi معطّل")
    base_url = str(unifi.get("url") or "").strip().rstrip("/")
    site = str(unifi.get("site") or "default").strip() or "default"
    if not base_url or not site or any(ch in site for ch in "/?#"):
        raise SourceError("unifi_config", "إعداد UniFi ناقص: الرابط أو الموقع غير صالح")
    try:
        timeout = min(30.0, max(1.0, float(unifi.get("timeout", 10))))
    except (TypeError, ValueError):
        timeout = 10.0
    verify_value = unifi.get("verify_tls", True)
    verify_tls = (_bool(verify_value, default=True)
                  if isinstance(verify_value, (bool, int, float, str)) else True)
    ca_bundle = (str(unifi.get("ca_bundle") or "").strip()
                 or os.environ.get("NABD_UNIFI_CA_BUNDLE", "").strip())
    api_key = (str(unifi.get("api_key") or "").strip()
               or os.environ.get("NABD_UNIFI_API_KEY", "").strip())
    user = str(unifi.get("user") or "").strip()
    password = str(unifi.get("password") or os.environ.get("NABD_UNIFI_PASSWORD", ""))
    try:
        max_clients = min(10000, max(1, int(unifi.get("max_clients", 5000))))
    except (TypeError, ValueError):
        max_clients = 5000
    session = requests.Session()
    session.verify = ca_bundle or verify_tls
    try:
        if api_key:
            session.headers.update({"X-API-KEY": api_key})
        else:
            if not user or not password:
                raise SourceError("unifi_config",
                                  "إعداد UniFi ناقص: لا مفتاح API ولا مستخدم/كلمة مرور")
            login = session.post(
                f"{base_url}/api/auth/login",
                json={"username": user, "password": password},
                timeout=timeout,
            )
            if login.status_code < 200 or login.status_code >= 300:
                raise SourceError("unifi_login",
                                  f"فشل تسجيل دخول UniFi (HTTP {login.status_code})")
        paths = (
            f"{base_url}/proxy/network/api/s/{site}/stat/sta",
            f"{base_url}/api/s/{site}/stat/sta",
        )
        response = None
        for url in paths:
            candidate = session.get(url, timeout=timeout)
            response = candidate
            if candidate.status_code != 404:
                break
        if response is None or response.status_code < 200 or response.status_code >= 300:
            code = response.status_code if response is not None else "?"
            raise SourceError("unifi_http",
                              f"فشل جلب عملاء UniFi (HTTP {code})")
        payload = response.json()
        rows = payload.get("data", []) if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            raise SourceError("unifi_payload", "رد UniFi بصيغة غير متوقعة")
        out = []
        seen = set()
        for row in rows[:max_clients]:
            if not isinstance(row, dict):
                continue
            mac = _mac(row.get("mac") or row.get("mac_address")).lower()
            if not mac or mac in seen:
                continue
            seen.add(mac)
            out.append({
                "mac": mac,
                "ip": str(row.get("ip") or row.get("last_ip") or "").strip(),
                "name": str(row.get("hostname") or row.get("name") or "").strip(),
                "ap": str(row.get("ap_name") or row.get("ap_mac") or "").strip(),
                "ssid": str(row.get("essid") or row.get("ssid") or "").strip(),
                "signal": _num_text(row.get("signal") or row.get("rssi")),
                "tx_rate": _num_text(row.get("tx_bytes-r") or row.get("tx_rate")),
                "rx_rate": _num_text(row.get("rx_bytes-r") or row.get("rx_rate")),
                "uptime": row.get("uptime", ""),
            })
        return out
    except SourceError:
        raise
    except (OSError, ValueError, TypeError, requests.RequestException) as exc:
        raise SourceError("unifi_network",
                          f"تعذر الوصول إلى UniFi ({type(exc).__name__})") from exc
    finally:
        try:
            session.close()
        except Exception:
            pass


def fetch_unifi_clients_result(cfg):
    """نتيجة مهيكلة: معطّل/فراغ مشروع/فشل مصدر — لا خلط بينها."""
    try:
        clients = _fetch_unifi_clients_inner(cfg)
    except SourceError as exc:
        if exc.code == "disabled":
            return {"ok": True, "disabled": True, "clients": [],
                    "partial": False, "error_code": "", "error": ""}
        return {"ok": False, "disabled": False, "clients": [],
                "partial": False, "error_code": exc.code, "error": exc.message}
    return {"ok": True, "disabled": False, "clients": clients,
            "partial": False, "error_code": "", "error": ""}


def fetch_unifi_clients(cfg):
    """توافق خلفي: قائمة فقط (الفشل يبدو فارغاً هنا؛ استخدم _result للصحة)."""
    return fetch_unifi_clients_result(cfg)["clients"]


def _resolve(name, vlan_parent):
    """يتتبع واجهة VLAN حتى المنفذ الفيزيائي تحتها."""
    seen = set()
    while name in vlan_parent and name not in seen:
        seen.add(name)
        name = vlan_parent[name]
    return name


def port_parents(eth, known, extra=None):
    """خريطة: اسم المنفذ -> اسم الجهاز المتصل به، من تعليق المنفذ أو من port_map يدوي."""
    mapping = {}
    for entry in eth:
        comment = str(entry.get("comment") or "")
        name = entry.get("name")
        if not name or not comment:
            continue
        for ip in IP_RE.findall(comment):
            if not _valid_ip(ip):
                continue
            for item in known:
                if item["ip"] == ip:
                    mapping[name] = item["name"]
        if name not in mapping:
            low = comment.lower()
            for item in known:
                candidate = re.escape(str(item["name"]).lower())
                if candidate and re.search(r"(?<![\w-])" + candidate + r"(?![\w-])", low):
                    mapping[name] = item["name"]
                    break
    mapping.update(extra or {})
    return mapping


def candidates(data, known, cfg):
    """يرجع قائمة بالأجهزة الجديدة (غير الموجودة في known) مع الأب والمجموعة."""
    exclude = set(cfg.get("exclude_interfaces") or ["WAN-interface"])
    only = set(cfg.get("only_interfaces") or [])
    known_names = {item["name"] for item in known}
    known_ips = {item["ip"] for item in known}
    taken = set(known_names)
    default_parent = next(
        (item["name"] for item in known if item.get("kind") == "router"),
        "Router" if "Router" in known_names else "",
    )
    new_group = _safe(cfg.get("new_group")) or "مكتشف"

    vlan_parent = {
        v["name"]: v.get("interface")
        for v in data.get("vlan", [])
        if v.get("name") and v.get("interface")
    }
    ports = port_parents(data.get("eth", []), known, cfg.get("port_map"))

    host_port = {}
    for host in data.get("hosts", []):
        mac = _mac(host.get("mac-address"))
        interface = host.get("on-interface")
        if mac and interface:
            host_port[mac] = _resolve(interface, vlan_parent)

    leases = [l for l in data.get("leases", []) if l.get("address")]
    dynamic_ips = {
        l["address"] for l in leases
        if _bool(l.get("dynamic")) and _valid_ip(l["address"])
    }
    lease_name = {
        l["address"]: (l.get("host-name") or l.get("comment"))
        for l in leases if _valid_ip(l["address"])
    }

    out = []

    def parent_of(port):
        parent = ports.get(port)
        return parent if parent in known_names or parent in taken else default_parent

    def add(ip, base, kind, group, parent):
        if not _valid_ip(ip) or ip in known_ips:
            return
        last = ip.split(".")
        name = _safe(base) or f"Dev-{last[-2]}-{last[-1]}"
        if name in taken:
            name = f"{name}-{last[-1]}"
        while name in taken:
            name += "_"
        taken.add(name)
        known_ips.add(ip)
        out.append({
            "name": name,
            "ip": ip,
            "kind": kind,
            "parent": parent,
            "group": _safe(group) or new_group,
        })

    for entry in data.get("arp", []):
        ip = str(entry.get("address") or "").strip()
        mac = _mac(entry.get("mac-address"))
        interface = entry.get("interface")
        if not ip or not mac or not _valid_ip(ip):
            continue
        if _bool(entry.get("invalid")) or _bool(entry.get("disabled")):
            continue
        if entry.get("complete") is not None and not _bool(entry.get("complete"), True):
            continue
        if interface in exclude or (only and interface not in only):
            continue
        if ip in dynamic_ips:
            continue
        add(ip, lease_name.get(ip), "device", new_group, parent_of(host_port.get(mac)))

    for neighbor in data.get("neigh", []):
        match = IP_RE.search(str(neighbor.get("address") or neighbor.get("address4") or ""))
        if not match:
            continue
        platform = (str(neighbor.get("platform") or "") + " " + str(neighbor.get("board") or "")).lower()
        kind = "switch" if ("mikrotik" in platform or "switch" in platform) else "neighbor"
        port = _resolve(neighbor.get("interface"), vlan_parent)
        add(match.group(0), neighbor.get("identity"), kind, "السويتشات", parent_of(port))

    return out
