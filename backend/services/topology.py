# -*- coding: utf-8 -*-
"""اكتشاف طوبولوجيا الشبكة تلقائياً (LLDP/CDP) عبر SNMP - MVP."""
from __future__ import annotations

import ipaddress

from snmp import SNMPClient

CFG = {}
RUNTIME = None
STATE = {"last": 0.0, "links": [], "error": None}

LLDP_REM_SYSNAME = "1.0.8802.1.1.2.1.4.1.1.9"
LLDP_REM_PORTID = "1.0.8802.1.1.2.1.4.1.1.7"
LLDP_REM_PORTDESC = "1.0.8802.1.1.2.1.4.1.1.8"
LLDP_REM_CHASSIS = "1.0.8802.1.1.2.1.4.1.1.5"
LLDP_LOC_PORTDESC = "1.0.8802.1.1.2.1.3.7.1.4"
LLDP_REM_MANADDR = "1.0.8802.1.1.2.1.4.2.1.3"  # ...<localPort>.<remIndex>.<addrSubtype>.<addrLen>.<addr...>

CDP_DEVICE_ID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
CDP_DEVICE_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
CDP_ADDRESS = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"


def configure(*, cfg, runtime):
    global CFG, RUNTIME
    CFG = cfg
    RUNTIME = runtime


def _snmp_creds(dev):
    snmp = (CFG.get("snmp") or {})
    community = (dev.get("snmp_community") or "").strip() or str(snmp.get("community") or "public")
    port = int(snmp.get("port", 161) or 161)
    timeout = float(snmp.get("timeout", 1.5) or 1.5)
    retries = int(snmp.get("retries", 1) or 1)
    return community, port, timeout, retries


def _make_client(dev):
    community, port, timeout, retries = _snmp_creds(dev)
    snmp = (CFG.get("snmp") or {})
    v3 = snmp.get("v3") or {}
    if (not (dev.get("snmp_community") or "").strip() and v3.get("enabled") and v3.get("user")):
        try:
            from snmpv3 import SNMPv3Client
            return SNMPv3Client(dev["ip"], v3["user"],
                                auth_key=v3.get("auth_password") or "",
                                priv_key=v3.get("priv_password") or "",
                                auth_protocol=v3.get("auth_protocol") or "sha",
                                priv_protocol=v3.get("priv_protocol") or "aes128",
                                security_level=v3.get("security_level") or "authPriv",
                                port=port, timeout=timeout, retries=retries)
        except Exception:
            pass
    return SNMPClient(dev["ip"], community, port=port, timeout=timeout, retries=retries)


def _walk(client, base, max_rows=500):
    try:
        return client.walk(base, max_rows=max_rows) or {}
    except Exception:
        return {}


def _suffix(oid, base):
    oid = str(oid or "").strip(".")
    base = str(base or "").strip(".")
    if oid == base:
        return ""
    pref = base + "."
    return oid[len(pref):] if oid.startswith(pref) else ""


def _parse_lldp_addr_oid(oid):
    # suffix: localPortNum.remIndex.addrSubtype.addrLen.addr...
    suf = _suffix(oid, LLDP_REM_MANADDR)
    parts = suf.split(".") if suf else []
    if len(parts) < 5:
        return None
    try:
        local_port = int(parts[0]); rem_idx = int(parts[1]); subtype = int(parts[2]); addr_len = int(parts[3])
        addr_parts = parts[4:4+addr_len]
        if len(addr_parts) != addr_len:
            return None
    except Exception:
        return None
    if subtype == 1 and addr_len == 4:  # ipv4
        try:
            ip = ".".join(str(int(x)) for x in addr_parts)
            ipaddress.IPv4Address(ip)
            return (local_port, rem_idx, ip)
        except Exception:
            return None
    return None


def _norm_name(s):
    return str(s or "").strip().lower()


def _build_indexes(devs):
    by_ip = {}
    by_name = {}
    by_mac = {}
    for d in devs:
        ip = str(d.get("ip") or "").strip()
        name = str(d.get("name") or "").strip()
        if ip:
            by_ip[ip] = d
        if name:
            by_name[_norm_name(name)] = d
            # also first label before dot
            by_name[_norm_name(name.split(".")[0])] = d
        mac = str(d.get("mac") or "").strip().lower().replace("-", ":")
        if mac:
            by_mac[mac] = d
    return by_ip, by_name, by_mac


def _match_device(remote, by_ip, by_name, by_mac):
    ip = str(remote.get("ip") or "").strip()
    if ip and ip in by_ip:
        return by_ip[ip], "ip"
    mac = str(remote.get("chassis") or "").strip().lower().replace("-", ":")
    if mac and mac in by_mac:
        return by_mac[mac], "mac"
    name = _norm_name(remote.get("sys_name"))
    if name and name in by_name:
        return by_name[name], "name"
    short = _norm_name(name.split(".")[0]) if name else ""
    if short and short in by_name:
        return by_name[short], "name"
    return None, None


def discover_topology(devs):
    """يرجع روابط مكتشفة عبر LLDP/CDP. لا يكتب على الأجهزة."""
    links = []
    errors = []
    by_ip, by_name, by_mac = _build_indexes(devs)
    for dev in devs:
        ip = str(dev.get("ip") or "").strip()
        name = str(dev.get("name") or "").strip()
        if not ip:
            continue
        # حاول فقط أجهزة الشبكة/المراقَبة عبر SNMP
        if not (str(dev.get("snmp") or "").strip().lower() in ("on", "true", "1", "yes") or dev.get("snmp_community") or (CFG.get("snmp") or {}).get("v3", {}).get("enabled")):
            # still try routers/switches? keep conservative
            kind = str(dev.get("kind") or "").lower()
            if kind not in ("router", "switch", "mikrotik", "cisco"):
                continue
        try:
            client = _make_client(dev)
        except Exception as e:
            errors.append(f"{name}: {e}")
            continue

        local_ports = {}
        for oid, val in _walk(client, LLDP_LOC_PORTDESC, 500).items():
            suf = _suffix(oid, LLDP_LOC_PORTDESC)
            if suf.isdigit():
                local_ports[int(suf)] = str(val)

        rem_name = {}
        rem_port = {}
        rem_chassis = {}
        for oid, val in _walk(client, LLDP_REM_SYSNAME, 1000).items():
            suf = _suffix(oid, LLDP_REM_SYSNAME); parts = suf.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                rem_name[(int(parts[0]), int(parts[1]))] = str(val)
        for oid, val in _walk(client, LLDP_REM_PORTDESC, 1000).items():
            suf = _suffix(oid, LLDP_REM_PORTDESC); parts = suf.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                rem_port[(int(parts[0]), int(parts[1]))] = str(val)
        for oid, val in _walk(client, LLDP_REM_PORTID, 1000).items():
            suf = _suffix(oid, LLDP_REM_PORTID); parts = suf.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                rem_port.setdefault((int(parts[0]), int(parts[1])), str(val))
        for oid, val in _walk(client, LLDP_REM_CHASSIS, 1000).items():
            suf = _suffix(oid, LLDP_REM_CHASSIS); parts = suf.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                rem_chassis[(int(parts[0]), int(parts[1]))] = str(val)

        rem_ip = {}
        for oid, _val in _walk(client, LLDP_REM_MANADDR, 1000).items():
            parsed = _parse_lldp_addr_oid(oid)
            if parsed:
                rem_ip[(parsed[0], parsed[1])] = parsed[2]

        seen = set()
        for key, sys_name in rem_name.items():
            local_port_num, rem_idx = key
            remote = {
                "sys_name": sys_name,
                "port": rem_port.get(key),
                "chassis": rem_chassis.get(key),
                "ip": rem_ip.get(key),
            }
            target, match_by = _match_device(remote, by_ip, by_name, by_mac)
            local_port = local_ports.get(local_port_num, str(local_port_num))
            link = {
                "local_name": name,
                "local_ip": ip,
                "local_port": local_port,
                "remote_name": str(target.get("name")) if target else (remote.get("sys_name") or ""),
                "remote_ip": str(target.get("ip")) if target else (remote.get("ip") or ""),
                "remote_port": remote.get("port") or "",
                "protocol": "lldp",
                "matched": bool(target),
                "match_by": match_by,
                "suggest_parent": name if target else None,
                "suggest_child": str(target.get("name")) if target else None,
            }
            sig = (link["local_name"], link["local_port"], link["remote_name"], link["remote_ip"], link["remote_port"])
            if sig in seen:
                continue
            seen.add(sig)
            links.append(link)

        # CDP fallback/additional
        cdp_dev = {}
        cdp_port = {}
        cdp_ip = {}
        for oid, val in _walk(client, CDP_DEVICE_ID, 1000).items():
            suf = _suffix(oid, CDP_DEVICE_ID); parts = suf.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                cdp_dev[(int(parts[0]), int(parts[1]))] = str(val)
        for oid, val in _walk(client, CDP_DEVICE_PORT, 1000).items():
            suf = _suffix(oid, CDP_DEVICE_PORT); parts = suf.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                cdp_port[(int(parts[0]), int(parts[1]))] = str(val)
        for oid, val in _walk(client, CDP_ADDRESS, 1000).items():
            suf = _suffix(oid, CDP_ADDRESS); parts = suf.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                # val may be raw bytes repr; SNMPClient may decode; best-effort parse
                raw = str(val)
                # sometimes "10.0.0.1"
                if raw.count('.') == 3:
                    cdp_ip[(int(parts[0]), int(parts[1]))] = raw
        for key, sys_name in cdp_dev.items():
            local_port = local_ports.get(key[0], str(key[0]))
            remote = {"sys_name": sys_name, "port": cdp_port.get(key), "ip": cdp_ip.get(key), "chassis": None}
            target, match_by = _match_device(remote, by_ip, by_name, by_mac)
            link = {
                "local_name": name, "local_ip": ip, "local_port": local_port,
                "remote_name": str(target.get("name")) if target else (remote.get("sys_name") or ""),
                "remote_ip": str(target.get("ip")) if target else (remote.get("ip") or ""),
                "remote_port": remote.get("port") or "", "protocol": "cdp",
                "matched": bool(target), "match_by": match_by,
                "suggest_parent": name if target else None,
                "suggest_child": str(target.get("name")) if target else None,
            }
            sig = (link["local_name"], link["local_port"], link["remote_name"], link["remote_ip"], link["remote_port"])
            if sig in seen: continue
            seen.add(sig); links.append(link)

        try:
            client.close()
        except Exception:
            pass

    STATE["last"] = __import__('time').time()
    STATE["links"] = links
    STATE["error"] = "; ".join(errors[:5]) if errors else None
    return {"ok": True, "links": links, "errors": errors[:20], "count": len(links)}
