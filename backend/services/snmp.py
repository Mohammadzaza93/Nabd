# -*- coding: utf-8 -*-
"""SNMP polling/helpers extracted from nabd.py."""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed

import copy
import json
import random
import re
import threading
import time

# External dependencies injected by nabd bootstrap.
log = None
log_event = None
notify = None
now_str = None
db_exec = None
db_execmany = None
LOCK = None
DEVS = None
RUNTIME = None
SNMP = None
CFG = None
DBM = None
suppressed = None
_as_int = None
_as_range = None
_as_bool = None
SNMPClient = None
SNMPError = None
SNMPTimeout = None
parse_sensors = None
track_snmp_changes = None
fmt_dur = None
bump_status = None
THRESHOLDS_DEFAULTS = {}
DISC_ON = False
DISC = {}
SNMP_ON = False
_get_snmp_on = None
_get_disc_on = None
_get_disc = None


def configure(**deps):
    g = globals()
    g.update(deps)
    host = deps.get("_host")
    if host is not None:
        # Resolve mutable names from host so tests/monkeypatches on nabd see through.
        for name in ("notify", "log", "log_event", "db_exec", "db_execmany", "now_str",
                     "bump_status", "suppressed", "parse_sensors", "fmt_dur",
                     "track_snmp_changes"):
            if hasattr(host, name):
                g[name] = (lambda _n=name, _h=host: lambda *a, **k: getattr(_h, _n)(*a, **k))()


# ---------------------------------------------------------------- SNMP والمراقبة الاحترافية
SYS_OIDS = {
    "descr": "1.3.6.1.2.1.1.1.0",
    "objectid": "1.3.6.1.2.1.1.2.0",
    "uptime": "1.3.6.1.2.1.1.3.0",
    "name": "1.3.6.1.2.1.1.5.0",
    "contact": "1.3.6.1.2.1.1.4.0",
    "location": "1.3.6.1.2.1.1.6.0",
}
IF_BASE = "1.3.6.1.2.1.2.2.1"
IF_COLUMNS = {2: "descr", 3: "type", 5: "speed_bps", 6: "mac", 7: "admin",
              8: "oper", 10: "in_octets", 11: "in_ucast", 12: "in_nucast",
              13: "in_discards", 14: "in_errors", 16: "out_octets",
              17: "out_ucast", 18: "out_nucast", 19: "out_discards", 20: "out_errors",
              21: "out_qlen"}
IFX_BASE = "1.3.6.1.2.1.31.1.1.1"
IFX_COLUMNS = {1: "name", 2: "in_mcast", 3: "in_bcast", 4: "out_mcast", 5: "out_bcast",
               6: "in_hc", 7: "hc_in_ucast", 8: "hc_in_mcast", 9: "hc_in_bcast",
               10: "out_hc", 11: "hc_out_ucast", 12: "hc_out_mcast", 13: "hc_out_bcast",
               15: "high_speed", 18: "alias"}
# EtherLike-MIB (dot3StatsTable) - indexed by ifIndex
DOT3_BASE = "1.3.6.1.2.1.10.7.2.1"
DOT3_COLUMNS = {
    2: "align_errors",
    3: "fcs_errors",
    4: "single_collisions",
    5: "multi_collisions",
    7: "deferred",
    8: "late_collisions",
    9: "excessive_collisions",
    10: "internal_mac_tx_errors",
    13: "frame_too_long",
    16: "internal_mac_rx_errors",
}
# EtherLike-MIB pause (dot3PauseTable)
DOT3_PAUSE_BASE = "1.3.6.1.2.1.10.7.10.1"
DOT3_PAUSE_COLUMNS = {3: "rx_pauses", 4: "tx_pauses"}
# RMON etherStatsTable (best-effort; index may not match ifIndex on all devices)
ETHER_BASE = "1.3.6.1.2.1.16.1.1.1"
ETHER_COLUMNS = {
    1: "drop_events",
    8: "undersize_pkts",
    10: "fragments",
    11: "jabbers",
    12: "crc_align",
}
CPU_WALK = "1.3.6.1.2.1.25.3.3.1.2"
CPU_UCD_IDLE = "1.3.6.1.4.1.2021.11.11.0"
MEM_BASE = "1.3.6.1.2.1.25.2.3.1"
MEM_COLUMNS = {3: "descr", 4: "unit", 5: "size", 6: "used"}
UCD_MEM_TOTAL = "1.3.6.1.4.1.2021.4.5.0"
UCD_MEM_AVAIL = "1.3.6.1.4.1.2021.4.6.0"
MT_OPT_BASE = "1.3.6.1.4.1.14988.1.1.19.1.1"
MT_OPT_COLUMNS = {1: "index", 2: "name", 3: "rx_loss", 4: "tx_fault",
                  5: "wavelength", 6: "temp", 7: "voltage", 8: "bias",
                  9: "tx_power", 10: "rx_power", 11: "vendor", 12: "serial"}
MT_WL_RTAB = "1.3.6.1.4.1.14988.1.1.1.2.1"
MT_WL_RTAB_COLUMNS = {1: "mac", 2: "iface", 3: "signal", 4: "tx_bytes",
                      5: "rx_bytes", 6: "tx_packets", 7: "rx_packets",
                      8: "tx_rate", 9: "rx_rate", 11: "uptime", 12: "snr"}
MT_WL_AP = "1.3.6.1.4.1.14988.1.1.1.3.1"
MT_WL_AP_COLUMNS = {4: "ssid", 5: "bssid", 6: "stations"}
MT_WL_STAT = "1.3.6.1.4.1.14988.1.1.1.1.1"
MT_WL_STAT_COLUMNS = {2: "tx_rate", 3: "rx_rate", 4: "signal", 5: "ssid",
                      6: "bssid", 7: "freq", 8: "band", 9: "tx_ccq", 10: "rx_ccq"}
UB_WL_STAT = "1.3.6.1.4.1.41112.1.4.5.1"
UB_WL_STAT_COLUMNS = {2: "ssid", 4: "ap_mac", 5: "signal", 6: "rssi",
                      7: "ccq", 8: "noise", 9: "tx_rate", 10: "rx_rate",
                      15: "stations"}
UB_WL_STA = "1.3.6.1.4.1.41112.1.4.7.1"
UB_WL_STA_COLUMNS = {1: "mac", 2: "name", 3: "signal", 4: "noise", 5: "distance",
                     6: "ccq", 10: "ip", 11: "tx_rate", 12: "rx_rate",
                     13: "tx_bytes", 14: "rx_bytes", 15: "uptime"}
MT_HEALTH_TEMP = "1.3.6.1.4.1.14988.1.1.3.10.0"
MT_HEALTH_CPU_TEMP = "1.3.6.1.4.1.14988.1.1.3.11.0"


def _cfg_range(key, default, low, high):
    try:
        value = float((SNMP or {}).get(key, default))
    except (TypeError, ValueError):
        return default
    return min(high, max(low, value))


def _backoff_map():
    """حالة تراجع لكل جهاز على RUNTIME (تُنشأ كسولاً لتوافق الاختبارات)."""
    state = getattr(RUNTIME, "snmp_backoff", None)
    if state is None:
        state = {}
        try:
            RUNTIME.snmp_backoff = state
        except Exception:
            pass
    return state


def _record_poll_result(name, ok, now=None):
    """يحدّث تراجع الجهاز: نجاح يصفّر، وفشل يضاعف الانتظار مع jitter."""
    now = time.time() if now is None else now
    base = _cfg_range("failure_backoff_seconds", 60, 0, 3600)
    cap = _cfg_range("failure_backoff_max_seconds", 900, 0, 86400)
    with RUNTIME.snmp_lock:
        state = _backoff_map()
        if ok or base <= 0 or cap <= 0:
            state.pop(name, None)
            return None
        failures = int((state.get(name) or {}).get("failures") or 0) + 1
        delay = min(cap, base * (2 ** min(failures - 1, 10)))
        delay *= random.uniform(0.8, 1.2)  # jitter يمنع تزامن العودة
        delay = min(cap, delay)
        state[name] = {"failures": failures, "next_at": now + delay,
                       "delay": round(delay, 1), "last_failure": now}
        return state[name]


def _backoff_remaining(name, now=None):
    now = time.time() if now is None else now
    with RUNTIME.snmp_lock:
        entry = _backoff_map().get(name) or {}
    return max(0.0, float(entry.get("next_at") or 0) - now)


class _DeadlineExceeded(Exception):
    """انتهاء مهلة الجهاز؛ لا تبتلعه مسارات walk المتسامحة مع أخطاء SNMP."""


class _DeadlineClient:
    """يفرض مهلة إجمالية على استعلام جهاز: فحص قبل كل طلب وقصّ مهلته."""

    def __init__(self, client, deadline_seconds):
        self._client = client
        self._deadline = (time.monotonic() + deadline_seconds
                          if deadline_seconds and deadline_seconds > 0 else None)

    def _check(self):
        if self._deadline is None:
            return
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise _DeadlineExceeded("تجاوز استعلام SNMP المهلة الإجمالية للجهاز")
        timeout = getattr(self._client, "timeout", None)
        if isinstance(timeout, (int, float)) and timeout > remaining:
            try:
                self._client.timeout = max(0.05, remaining)
            except Exception:
                pass

    def get(self, *args, **kwargs):
        self._check()
        return self._client.get(*args, **kwargs)

    def walk(self, *args, **kwargs):
        self._check()
        return self._client.walk(*args, **kwargs)

    def get_one(self, *args, **kwargs):
        self._check()
        return self._client.get_one(*args, **kwargs)

    def close(self):
        try:
            self._client.close()
        except Exception:
            pass

    def __getattr__(self, item):
        return getattr(self._client, item)


def _num(value, default=None):
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        return value
    try:
        text = str(value).strip()
        return float(text) if "." in text else int(text)
    except (TypeError, ValueError):
        return default


def _safe_walk(client, base, max_rows=4000):
    try:
        return client.walk(base, max_rows=max_rows)
    except (SNMPError, OSError):
        return {}


def _walk_table(client, base, columns, max_rows=4000):
    """جدول متسامح: يتوقف عند أول عمود لا يستجيب بدل تعليق الاستعلام."""
    out = {}
    for col, name in columns.items():
        try:
            walked = client.walk(f"{base}.{col}", max_rows=max_rows)
        except (SNMPError, OSError):
            break
        prefix = f"{base}.{col}."
        for oid, value in walked.items():
            if not oid.startswith(prefix):
                continue
            idx = oid[len(prefix):]
            out.setdefault(idx, {})[name] = value
    return out


def _detect_vendor(descr, objectid, profile=""):
    profile = str(profile or "auto").lower()
    if profile in ("mikrotik", "routeros"):
        return "mikrotik"
    if profile in ("ubiquiti", "ubnt"):
        return "ubiquiti"
    if profile == "generic":
        return "generic"
    text = str(descr or "").lower()
    oid = str(objectid or "")
    if oid.startswith("1.3.6.1.4.1.14988") or "routeros" in text or "mikrotik" in text:
        return "mikrotik"
    if oid.startswith("1.3.6.1.4.1.41112") or "ubiquiti" in text or "airmax" in text or "air os" in text:
        return "ubiquiti"
    return "generic"


def _alert_ready(kind, name, key=""):
    cooldown = _as_int(SNMP.get("alert_cooldown_minutes", 30), 30, 0) * 60
    now = time.time()
    skey = (kind, name, key)
    with RUNTIME.snmp_lock:
        last = RUNTIME.snmp_alerts.get(skey, 0)
        if cooldown and now - last < cooldown:
            return False
        RUNTIME.snmp_alerts[skey] = now
        if len(RUNTIME.snmp_alerts) > 4000:
            cut = now - 86400
            for k, when in list(RUNTIME.snmp_alerts.items()):
                if when < cut:
                    RUNTIME.snmp_alerts.pop(k, None)
    return True


def _snmp_credentials(dev):
    community = (dev.get("snmp_community") or "").strip() or str(SNMP.get("community") or "public")
    return community, _as_int(SNMP.get("port", 161), 161, 1), _as_range(
        SNMP.get("timeout", 1.5), 1.5, 0.2, 15), _as_int(SNMP.get("retries", 1), 1, 0)


def _make_snmp_client(dev):
    """ينشئ عميل SNMP المناسب للجهاز: v3 إن كان مفعّلاً، وإلا v2c.

    الأولوية: community خاصة بالجهاز (v2c) ثم SNMPv3 إذا كان مفعّلاً في الإعدادات.
    عند تفعيل ``snmp.require_v3`` يُرفض أي رجوع إلى v2c (fail-closed).
    """
    community, port, timeout, retries = _snmp_credentials(dev)
    v3 = SNMP.get("v3") or {}
    require_v3 = bool(SNMP.get("require_v3", False))
    v3_ready = bool(v3.get("enabled") and v3.get("user"))
    if require_v3:
        if not v3_ready:
            raise SNMPError("SNMPv3 مطلوب حسب السياسة لكنه غير مهيأ (snmp.v3.user/enabled)")
        from snmpv3 import SNMPv3Client
        return SNMPv3Client(dev["ip"], v3["user"],
                            auth_key=v3.get("auth_password") or "",
                            priv_key=v3.get("priv_password") or "",
                            auth_protocol=v3.get("auth_protocol") or "sha",
                            priv_protocol=v3.get("priv_protocol") or "aes128",
                            security_level=v3.get("security_level") or "authPriv",
                            port=port, timeout=timeout, retries=retries)
    if (not (dev.get("snmp_community") or "").strip() and v3_ready):
        from snmpv3 import SNMPv3Client
        return SNMPv3Client(dev["ip"], v3["user"],
                            auth_key=v3.get("auth_password") or "",
                            priv_key=v3.get("priv_password") or "",
                            auth_protocol=v3.get("auth_protocol") or "sha",
                            priv_protocol=v3.get("priv_protocol") or "aes128",
                            security_level=v3.get("security_level") or "authPriv",
                            port=port, timeout=timeout, retries=retries)
    return SNMPClient(dev["ip"], community, port=port, timeout=timeout, retries=retries,
                      require_v3=False, allow_v2c=bool(SNMP.get("allow_v2c_fallback", True)))


def _if_name(row, index):
    return str(row.get("name") or row.get("descr") or f"if{index}").strip()


def _read_cpu(client, vendor):
    total, count = 0, 0
    walked = _safe_walk(client, CPU_WALK, max_rows=64)
    for value in walked.values():
        n = _num(value)
        if n is not None and 0 <= n <= 100:
            total += n
            count += 1
    if count:
        return round(total / count, 1)
    idle = _num(client.get_one(CPU_UCD_IDLE))
    if idle is not None and 0 <= idle <= 100:
        return round(100 - idle, 1)
    return None


def _read_memory(client):
    rows = _walk_table(client, MEM_BASE, MEM_COLUMNS, max_rows=128)
    best = None
    for row in rows.values():
        descr = str(row.get("descr") or "").lower()
        unit = _num(row.get("unit"))
        size = _num(row.get("size"))
        used = _num(row.get("used"))
        if unit is None or size is None:
            continue
        if size <= 0:
            continue
        score = size * unit
        if any(k in descr for k in ("physical", "main memory", "system memory", "ram")):
            score *= 4
        if best is None or score > best[0]:
            best = (score, unit, size, used or 0, descr)
    if best:
        _score, unit, size, used, descr = best
        total = int(size * unit)
        used_b = int(min(size, used) * unit)
        pct = round(used_b * 100 / total, 1) if total else None
        return {"total": total, "used": used_b,
                "free": max(0, total - used_b), "pct": pct, "label": descr}
    total_kb = _num(client.get_one(UCD_MEM_TOTAL))
    avail_kb = _num(client.get_one(UCD_MEM_AVAIL))
    if total_kb and avail_kb is not None:
        total = int(total_kb * 1024)
        free = int(max(0, min(total_kb, avail_kb)) * 1024)
        return {"total": total, "used": total - free, "free": free,
                "pct": round((total - free) * 100 / total, 1) if total else None,
                "label": "RAM"}
    return None


def _read_interfaces(client, rates_prev, now):
    base_rows = _walk_table(client, IF_BASE, IF_COLUMNS)
    xrows = _walk_table(client, IFX_BASE, IFX_COLUMNS)
    # Detailed ethernet counters (best-effort). Many switches expose dot3Stats*;
    # RMON etherStats is optional and its index may not match ifIndex.
    dot3 = _walk_table(client, DOT3_BASE, DOT3_COLUMNS, max_rows=4000)
    dot3p = _walk_table(client, DOT3_PAUSE_BASE, DOT3_PAUSE_COLUMNS, max_rows=4000)
    ether = _walk_table(client, ETHER_BASE, ETHER_COLUMNS, max_rows=4000)
    interfaces = []
    total_in = total_out = 0.0
    prev_oper = {}
    for idx, row in base_rows.items():
        xrow = xrows.get(idx, {})
        name = _if_name({**row, **xrow}, idx)
        admin = _num(row.get("admin"))
        oper = _num(row.get("oper"))
        high = _num(xrow.get("high_speed"))
        if high is not None and high > 0:
            speed = round(high, 1)
        else:
            speed = round((_num(row.get("speed_bps"), 0) or 0) / 1_000_000, 1)
        in_oct = _num(xrow.get("in_hc"))
        if in_oct is None:
            in_oct = _num(row.get("in_octets"), 0)
        out_oct = _num(xrow.get("out_hc"))
        if out_oct is None:
            out_oct = _num(row.get("out_octets"), 0)
        in_oct, out_oct = int(in_oct or 0), int(out_oct or 0)

        # Packet counters (prefer 64-bit HC from ifXTable)
        in_ucast = _num(xrow.get("hc_in_ucast"))
        if in_ucast is None:
            in_ucast = _num(row.get("in_ucast"))
        out_ucast = _num(xrow.get("hc_out_ucast"))
        if out_ucast is None:
            out_ucast = _num(row.get("out_ucast"))
        in_mcast = _num(xrow.get("hc_in_mcast"))
        if in_mcast is None:
            in_mcast = _num(xrow.get("in_mcast"))
        out_mcast = _num(xrow.get("hc_out_mcast"))
        if out_mcast is None:
            out_mcast = _num(xrow.get("out_mcast"))
        in_bcast = _num(xrow.get("hc_in_bcast"))
        if in_bcast is None:
            in_bcast = _num(xrow.get("in_bcast"))
        out_bcast = _num(xrow.get("hc_out_bcast"))
        if out_bcast is None:
            out_bcast = _num(xrow.get("out_bcast"))

        in_ucast_i = int(in_ucast or 0)
        out_ucast_i = int(out_ucast or 0)
        in_mcast_i = int(in_mcast or 0) if in_mcast is not None else None
        out_mcast_i = int(out_mcast or 0) if out_mcast is not None else None
        in_bcast_i = int(in_bcast or 0) if in_bcast is not None else None
        out_bcast_i = int(out_bcast or 0) if out_bcast is not None else None
        in_nucast = _num(row.get("in_nucast"))
        out_nucast = _num(row.get("out_nucast"))

        if in_mcast_i is not None or in_bcast_i is not None:
            in_total_pkts = in_ucast_i + (in_mcast_i or 0) + (in_bcast_i or 0)
        else:
            in_total_pkts = in_ucast_i + int(in_nucast or 0)
        if out_mcast_i is not None or out_bcast_i is not None:
            out_total_pkts = out_ucast_i + (out_mcast_i or 0) + (out_bcast_i or 0)
        else:
            out_total_pkts = out_ucast_i + int(out_nucast or 0)

        in_bps = out_bps = 0
        in_pps = out_pps = 0
        was = rates_prev.get(idx)
        if was:
            p_ts = was[0]
            p_in = was[1]
            p_out = was[2]
            p_oper = was[3]
            p_in_pkts = was[4] if len(was) > 4 else None
            p_out_pkts = was[5] if len(was) > 5 else None
            dt = now - p_ts
            if dt > 0.5:
                if in_oct >= p_in:
                    in_bps = round((in_oct - p_in) * 8 / dt)
                if out_oct >= p_out:
                    out_bps = round((out_oct - p_out) * 8 / dt)
                if p_in_pkts is not None and in_total_pkts >= p_in_pkts:
                    in_pps = round((in_total_pkts - p_in_pkts) / dt, 2)
                if p_out_pkts is not None and out_total_pkts >= p_out_pkts:
                    out_pps = round((out_total_pkts - p_out_pkts) / dt, 2)
            prev_oper[name] = p_oper
        total_in += in_bps
        total_out += out_bps
        d3 = dot3.get(idx, {})
        d3p = dot3p.get(idx, {})
        rmon = ether.get(idx, {})
        # Best-effort mapping to switch "port counters" fields.
        rx_pauses = int(_num(d3p.get("rx_pauses"), 0) or 0)
        tx_pauses = int(_num(d3p.get("tx_pauses"), 0) or 0)
        fcs = int(_num(d3.get("fcs_errors"), 0) or 0)
        align = int(_num(d3.get("align_errors"), 0) or 0)
        rx_mac_errors = align + int(_num(d3.get("internal_mac_rx_errors"), 0) or 0)
        # RMON fields may be unavailable or indexed differently; fall back to 0.
        jabber = int(_num(rmon.get("jabbers"), 0) or 0)
        runts = int(_num(rmon.get("undersize_pkts"), 0) or 0)
        fragments = int(_num(rmon.get("fragments"), 0) or 0)
        tx_deferred = int(_num(d3.get("deferred"), 0) or 0)
        tx_single = int(_num(d3.get("single_collisions"), 0) or 0)
        tx_multi = int(_num(d3.get("multi_collisions"), 0) or 0)
        tx_excessive = int(_num(d3.get("excessive_collisions"), 0) or 0)
        tx_late = int(_num(d3.get("late_collisions"), 0) or 0)
        tx_collisions = tx_single + tx_multi + tx_excessive + tx_late
        out_qlen = _num(row.get("out_qlen"))
        interfaces.append({
            "index": idx, "name": name,
            "descr": str(row.get("descr") or ""),
            "alias": str(xrow.get("alias") or ""),
            "type": _num(row.get("type"), 0),
            "mac": str(row.get("mac") or ""),
            "admin": int(admin) if admin is not None else None,
            "oper": int(oper) if oper is not None else None,
            "speed": speed,
            "in_octets": in_oct, "out_octets": out_oct,
            "in_bps": in_bps, "out_bps": out_bps,
            "in_pps": in_pps, "out_pps": out_pps,
            "in_pkts": in_total_pkts, "out_pkts": out_total_pkts,
            "in_ucast_pkts": in_ucast_i, "out_ucast_pkts": out_ucast_i,
            "in_bcast_pkts": in_bcast_i, "out_bcast_pkts": out_bcast_i,
            "in_mcast_pkts": in_mcast_i, "out_mcast_pkts": out_mcast_i,
            "out_qlen": int(out_qlen) if out_qlen is not None else None,
            "in_errors": int(_num(row.get("in_errors"), 0) or 0),
            "out_errors": int(_num(row.get("out_errors"), 0) or 0),
            "in_discards": int(_num(row.get("in_discards"), 0) or 0),
            "out_discards": int(_num(row.get("out_discards"), 0) or 0),
            # Detailed counters (switch/ethernet). 0 when not supported.
            "rx_pauses": rx_pauses,
            "rx_mac_errors": rx_mac_errors,
            "rx_fcs_errors": fcs,
            "rx_jabbers": jabber,
            "rx_runts": runts,
            "rx_fragments": fragments,
            "rx_overruns": 0,  # not available via standard MIB
            "tx_pauses": tx_pauses,
            "tx_underruns": 0,  # not available via standard MIB
            "tx_collisions": tx_collisions,
            "tx_multi_collisions": tx_multi,
            "tx_excessive_collisions": tx_excessive,
            "tx_late_collisions": tx_late,
            "tx_deferred": tx_deferred,
            "reset_errors": 0,  # vendor-specific; not available via standard MIB
        })
    interfaces.sort(key=lambda r: (
        0 if (r["oper"] == 1) else 1,
        0 if "/" not in r["name"] else 1,
        r["name"],
    ))
    new_prev = {r["index"]: (now, r["in_octets"], r["out_octets"], r["oper"], r["in_pkts"], r["out_pkts"])
                for r in interfaces}
    return interfaces, new_prev, round(total_in), round(total_out)


def _read_optical(client, vendor):
    if vendor not in ("mikrotik", "auto"):
        return []
    rows = _walk_table(client, MT_OPT_BASE, MT_OPT_COLUMNS, max_rows=64)
    sfp = []
    for idx, row in rows.items():
        name = str(row.get("name") or "").strip() or f"SFP {idx}"

        def scaled(key, div, row=row):
            value = _num(row.get(key))
            return round(value / div, 2) if value is not None else None
        rx = scaled("rx_power", 1000)
        tx = scaled("tx_power", 1000)
        wavelength = _num(row.get("wavelength"))
        sfp.append({
            "index": idx, "name": name,
            "rx": rx, "tx": tx,
            "temp": _num(row.get("temp")),
            "voltage": scaled("voltage", 1000),
            "bias": scaled("bias", 1000),
            "wavelength": round(wavelength / 100) if wavelength else None,
            "rx_loss": bool(_num(row.get("rx_loss"), 0)),
            "tx_fault": bool(_num(row.get("tx_fault"), 0)),
            "vendor": str(row.get("vendor") or ""),
            "serial": str(row.get("serial") or ""),
        })
    sfp.sort(key=lambda r: r["name"])
    return sfp


ARP_PHYS = "1.3.6.1.2.1.4.22.1.2"   # ipNetToMediaPhysAddress: MAC لكل IP


def norm_mac(value):
    """يوحّد صيغة MAC. البايتات القابلة للطباعة قد تصل نصاً فنعيدها سداسية."""
    text = str(value or "")
    if len(text) == 6:
        return ":".join(f"{ord(ch) & 0xff:02x}" for ch in text)
    digits = re.sub(r"[^0-9a-fA-F]", "", text).lower()
    if len(digits) != 12:
        return text.lower()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def _read_arp(client):
    """خريطة MAC -> IP من جدول ARP في الراوتر أو نقطة الوصول."""
    out = {}
    for oid, value in _safe_walk(client, ARP_PHYS).items():
        parts = oid.split(".")
        mac = norm_mac(value)
        if len(parts) >= 4 and len(mac) == 17:
            out[mac] = ".".join(parts[-4:])
    return out


def _mbps(value):
    value = _num(value)
    # أغلب الأجهزة تعيد السرعة بالبت/ثانية
    return round(value / 1e6, 1) if value is not None and value > 100000 else value


def _seconds(ticks):
    ticks = _num(ticks)
    return None if ticks is None else int(ticks // 100)


def _read_wifi_bridge(client):
    """احتياطي عام لأي AP: يستنتج المتصلين من جدول التمرير القياسي dot1dTpFdb.

    يعمل على Ruijie وغيرها من الأجهزة التي لا نملك MIB الخاصة بها: عنوان MAC
    لكل مدخل هو لاحقة OID، والقيمة منفذ الجسر الذي يُربط بـ ifIndex ثم اسم المنفذ.
    """
    try:
        fdb = client.walk("1.3.6.1.2.1.17.4.3.1.2", max_rows=2000)
    except Exception:
        return []
    if not fdb:
        return []
    try:
        port_if = client.walk("1.3.6.1.2.1.17.1.4.1.2", max_rows=256)
    except Exception:
        port_if = {}
    if_names = {}
    try:
        for oid, val in client.walk("1.3.6.1.2.1.2.2.1.2", max_rows=512).items():
            if_names[oid.rsplit(".", 1)[-1]] = str(val)
    except Exception:
        pass
    out = []
    for oid, port in fdb.items():
        parts = oid.split(".")[-6:]
        try:
            mac_bytes = [int(p) for p in parts]
        except ValueError:
            continue
        if len(mac_bytes) != 6 or any(not 0 <= b <= 255 for b in mac_bytes):
            continue
        if mac_bytes[0] & 1:      # multicast/broadcast ليس جهازاً
            continue
        mac = ":".join(f"{b:02x}" for b in mac_bytes)
        if_idx = port_if.get(f"1.3.6.1.2.1.17.1.4.1.2.{port}")
        iface = if_names.get(str(if_idx), "") if if_idx is not None else ""
        out.append({"kind": "client", "mac": mac, "name": "", "ssid": iface,
                    "signal": None, "noise": None, "snr": None, "tx_rate": None,
                    "rx_rate": None, "ccq": None, "freq": None, "band": "",
                    "ip": "", "uptime": None, "tx_bytes": None, "rx_bytes": None})
    return out


def _read_wifi(client, vendor):
    wifi = []

    def add(row, kind, extra=None):
        item = {"kind": kind, "mac": str(row.get("mac") or ""),
                "name": str(row.get("name") or ""),
                "ssid": str(row.get("ssid") or ""),
                "signal": _num(row.get("signal")),
                "noise": _num(row.get("noise")),
                "snr": _num(row.get("snr")),
                "tx_rate": _num(row.get("tx_rate")),
                "rx_rate": _num(row.get("rx_rate")),
                "ccq": _num(row.get("ccq")),
                "freq": _num(row.get("freq")),
                "band": str(row.get("band") or ""),
                "ip": str(row.get("ip") or ""),
                "uptime": _num(row.get("uptime")),
                "tx_bytes": _num(row.get("tx_bytes")),
                "rx_bytes": _num(row.get("rx_bytes"))}
        if extra:
            item.update(extra)
        wifi.append(item)
    if vendor in ("mikrotik", "auto"):
        rows = _walk_table(client, MT_WL_RTAB, MT_WL_RTAB_COLUMNS, max_rows=2000)
        for idx, row in rows.items():
            parts = idx.split(".")
            if not row.get("mac") and len(parts) >= 7:
                row["mac"] = ":".join(f"{int(p):02x}" for p in parts[-7:-1])
            add(row, "client", {"mac": norm_mac(row.get("mac")),
                                "tx_rate": _mbps(row.get("tx_rate")),
                                "rx_rate": _mbps(row.get("rx_rate")),
                                "uptime": _seconds(row.get("uptime"))})
        aps = _walk_table(client, MT_WL_AP, MT_WL_AP_COLUMNS, max_rows=256)
        for idx, row in aps.items():
            add(row, "ap", {"name": f"AP {idx}", "ccq": None})
        radios = _walk_table(client, MT_WL_STAT, MT_WL_STAT_COLUMNS, max_rows=256)
        for idx, row in radios.items():
            add(row, "radio", {"name": str(row.get("ssid") or f"radio{idx}"),
                               "ccq": _num(row.get("tx_ccq"))})
    if vendor in ("ubiquiti", "auto"):
        rows = _walk_table(client, UB_WL_STA, UB_WL_STA_COLUMNS, max_rows=2000)
        for _idx, row in rows.items():
            add(row, "client", {"mac": norm_mac(row.get("mac")),
                                "tx_rate": _mbps(row.get("tx_rate")),
                                "rx_rate": _mbps(row.get("rx_rate")),
                                "distance": _num(row.get("distance")),
                                "uptime": _seconds(row.get("uptime"))})
        aps = _walk_table(client, UB_WL_STAT, UB_WL_STAT_COLUMNS, max_rows=256)
        for idx, row in aps.items():
            add(row, "ap", {"name": f"AP {idx}",
                            "ccq": _num(row.get("ccq")),
                            "stations": _num(row.get("stations"))})
    if not any(w["kind"] == "client" for w in wifi):
        # لا MIB واي فاي معروفة لهذا النوع: نستخدم جدول التمرير القياسي
        wifi.extend(_read_wifi_bridge(client))
    if not wifi:
        return []
    # إزالة التكرار: نفس MAC قد يظهر في جدول العميل وجدول الراديو
    seen, unique = set(), []
    for item in wifi:
        key = (item["kind"], item["mac"] or item["name"] or item["ssid"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    unique.sort(key=lambda r: (0 if r["kind"] == "client" else 1,
                               -(r["signal"] if isinstance(r["signal"], (int, float)) else -999)))
    return unique


def _read_temperature(client, vendor):
    if vendor == "mikrotik":
        for oid in (MT_HEALTH_TEMP, MT_HEALTH_CPU_TEMP):
            value = _num(client.get_one(oid))
            if value is not None and 0 < value < 150:
                return value
    return None


def _dev_limit(dev, key, default):
    """عتبة الجهاز إن وُجدت، ثم عتبة نوعه، وإلا العتبة العامة من الإعدادات.

    عتبة النوع تُقيَّد بالعتبة العامة فلا تُرخيها: الأشد (الأدنى) يفوز،
    باستثناء sfp_rx_min السالب حيث الأعلى أكثر صرامة.
    """
    value = (dev.get("limits") or {}).get(key)
    if value is not None:
        return value
    kind = str(dev.get("kind") or "").lower()
    kind_value = (THRESHOLDS_DEFAULTS.get(kind) or {}).get(key)
    if isinstance(kind_value, (int, float)) and isinstance(default, (int, float)):
        if key == "sfp_rx_min":
            return max(kind_value, default)
        return min(kind_value, default)
    return default


def _sensor_number(raw, scale=1.0):
    value = _num(raw)
    if value is None:
        match = re.search(r"-?\d+(?:\.\d+)?", str(raw or ""))
        value = _num(match.group(0)) if match else None
    if value is None:
        return None
    try:
        return round(float(value) * float(scale or 1.0), 4)
    except (TypeError, ValueError, OverflowError):
        return None


def _sensor_state(value, cfg):
    if not isinstance(value, (int, float)):
        return "unknown"
    warn, crit = float(cfg.get("warn") or 0), float(cfg.get("crit") or 0)
    low = bool(cfg.get("low"))
    if crit and ((low and value <= crit) or (not low and value >= crit)):
        return "critical"
    if warn and ((low and value <= warn) or (not low and value >= warn)):
        return "warning"
    return "ok"


def _read_custom_sensors(client, sensors):
    """يقرأ OIDs المعرّفة من المستخدم دفعة واحدة ويحسب حالتها."""
    if not sensors:
        return []
    try:
        values = client.get([s["oid"] for s in sensors])
    except (SNMPError, OSError):
        return []
    out = []
    for s in sensors:
        raw = values.get(s["oid"])
        if raw is None:
            raw = values.get("." + s["oid"])
        value = _sensor_number(raw, s.get("scale"))
        out.append({"name": s["name"], "oid": s["oid"],
                    "unit": s.get("unit") or "", "raw": str(raw) if raw is not None else None,
                    "value": value, "state": _sensor_state(value, s)})
    return out


def _store_sensor_samples(now, name, sensors):
    rows = [(now, name, s["name"], s["value"], s["state"])
            for s in sensors if isinstance(s.get("value"), (int, float))]
    if rows:
        try:
            db_execmany("INSERT INTO sensor_samples VALUES (?,?,?,?,?)", rows)
        except Exception as e:
            log(f"تعذر حفظ عينات المستشعرات: {e}")


ARP_KINDS = {"router", "mikrotik", "routeros", "wifi", "ap", "ubiquiti", "ubnt", "wireless"}
WIFI_LOCK = threading.Lock()
ROUTER_NAMES = {"at": 0.0, "map": {}}   # من ARP و DHCP في راوتر مايكروتك
CLIENT_FIELDS = ("ssid", "signal", "noise", "snr", "tx_rate", "rx_rate", "ccq", "distance",
                 "freq", "band", "tx_bytes", "rx_bytes", "uptime", "source")
LEFT_AFTER = 2   # عدد القراءات الناجحة المتتالية التي يغيب فيها العميل ليُعد غادر


def refresh_router_names(now):
    if not (_get_disc_on() if _get_disc_on else DISC_ON) or now - ROUTER_NAMES["at"] < 300:
        return
    ROUTER_NAMES["at"] = now
    try:
        import discover
        ROUTER_NAMES["map"] = discover.fetch_names(_get_disc() if _get_disc else DISC)
    except Exception as e:
        log(f"تعذر جلب أسماء الأجهزة من الراوتر: {e}")


def mac_directory():
    """MAC -> {ip, name} من DHCP الراوتر وجداول ARP المقروءة عبر SNMP."""
    found = {mac: dict(v) for mac, v in ROUTER_NAMES["map"].items()}
    with RUNTIME.snmp_lock:
        tables = [dict(s.get("arp") or {}) for s in RUNTIME.snmp_state.values()]
    for table in tables:
        for mac, ip in table.items():
            item = found.setdefault(mac, {"ip": "", "name": ""})
            item["ip"] = item["ip"] or ip
    return found


def note_new_macs(ap, current, directory, old, now):
    """يسجّل العناوين التي لم تُرَ من قبل وينبّه إليها. يُستدعى تحت WIFI_LOCK."""
    seen = {r[0] for r in db_exec("SELECT mac FROM known_macs")}
    fresh = [mac for mac in current if mac not in seen]
    if not fresh:
        return
    elsewhere = {r[0] for r in db_exec("SELECT DISTINCT mac FROM wifi_clients")}
    db_execmany("INSERT INTO known_macs(mac,label,known,first_seen) VALUES (?,?,?,?)",
                [(mac, "", 0, now) for mac in fresh])
    # أول قراءة للنقطة هي خط الأساس: لا ننبّه عمّن كان متصلاً قبل بدء المتابعة
    if not old:
        return
    fresh = [mac for mac in fresh if mac not in elsewhere]
    if not fresh or suppressed(ap):
        return
    lines = []
    for mac in fresh:
        known = directory.get(mac) or {}
        ip = current[mac].get("ip") or known.get("ip") or ""
        label = known.get("name") or current[mac].get("name") or "بلا اسم"
        lines.append(f"• {label} — {ip or 'IP غير معروف'} — {mac}")
        log_event(now, ap, ip or mac, "new_client")
    more = f"\n... و{len(lines) - 10} غيرها" if len(lines) > 10 else ""
    notify(f"📶 جهاز غير معروف اتصل بـ {ap}\n" + "\n".join(lines[:10]) + more +
           f"\nالوقت: {now_str()}", "new_client")


def mac_labels():
    """MAC -> (الاسم الذي أعطاه المستخدم، هل عُلّم معروفاً)."""
    return {r[0]: (r[1] or "", bool(r[2]))
            for r in db_exec("SELECT mac,label,known FROM known_macs")}


def track_wifi(ap, wifi, arp, now, mark_gone=True):
    """يحفظ من اتصل بالنقطة ومن غادرها. يُستدعى بعد كل قراءة SNMP ناجحة فقط."""
    directory = mac_directory()
    with LOCK:
        infra_ips = {d["ip"] for d in DEVS.values()}
    current = {w["mac"]: w for w in wifi if w.get("kind") == "client" and w.get("mac")
               and arp.get(w["mac"]) not in infra_ips
               and w.get("mac") not in {""}}
    with WIFI_LOCK:
        old = {r[0]: r for r in db_exec(
            "SELECT mac,ip,name,first_seen,since,last_seen,missed,details "
            "FROM wifi_clients WHERE ap=?", (ap,))}
        note_new_macs(ap, current, directory, old, now)
        inserts, updates = [], []
        for mac, w in current.items():
            known = directory.get(mac) or {}
            row = old.get(mac)
            ip = w.get("ip") or arp.get(mac) or known.get("ip") or (row[1] if row else "")
            label = known.get("name") or w.get("name") or (row[2] if row else "")
            details = json.dumps({k: w.get(k) for k in CLIENT_FIELDS
                                  if w.get(k) not in (None, "")}, ensure_ascii=False)
            if row:
                since = now if row[6] >= LEFT_AFTER else row[4]
                updates.append((ip, label, since, now, 0, details, ap, mac))
            else:
                inserts.append((ap, mac, ip, label, now, now, now, 0, details))
        # بيانات جزئية: حدّث الحاضرين فقط، لا تعلن غياب من لم يُقرأ جدولهم.
        gone = ([(row[6] + 1, ap, mac) for mac, row in old.items()
                 if mac not in current] if mark_gone else [])
        if inserts:
            db_execmany("INSERT INTO wifi_clients(ap,mac,ip,name,first_seen,since,last_seen,"
                        "missed,details) VALUES (?,?,?,?,?,?,?,?,?)", inserts)
        if updates:
            db_execmany("UPDATE wifi_clients SET ip=?,name=?,since=?,last_seen=?,missed=?,"
                        "details=? WHERE ap=? AND mac=?", updates)
        if gone:
            db_execmany("UPDATE wifi_clients SET missed=? WHERE ap=? AND mac=?", gone)


def poll_device(name, force=False):
    """يستعلم جهازاً واحداً عبر SNMP ويحدّث الحالة والرسوم والتنبيهات."""
    with LOCK:
        dev = DEVS.get(name)
        dev = dict(dev) if dev else None
    if not dev:
        return {"ok": False, "error": "لم أجد الجهاز"}
    silent = suppressed(name)
    now = time.time()
    state_prev = RUNTIME.snmp_state.get(name) or {}
    client = None
    try:
        client = _DeadlineClient(
            _make_snmp_client(dev),
            _cfg_range("device_deadline_seconds", 60, 0, 3600))
        sysvals = client.get(list(SYS_OIDS.values()))
        sysmap = {key: sysvals.get(oid) for key, oid in SYS_OIDS.items()}
        descr = sysmap.get("descr")
        if descr is None and not sysmap.get("objectid"):
            raise SNMPTimeout("لا استجابة SNMP")
        vendor = _detect_vendor(descr, sysmap.get("objectid"), dev.get("profile"))
        cpu = _read_cpu(client, vendor)
        memory = _read_memory(client)
        interfaces, new_prev, total_in, total_out = _read_interfaces(
            client, RUNTIME.snmp_prev.get(name, {}), now)
        sfp = _read_optical(client, vendor)
        wifi = _read_wifi(client, vendor)
        kind = (dev.get("kind") or "").lower()
        arp = _read_arp(client) if kind in ARP_KINDS or wifi else {}
        temp = _read_temperature(client, vendor)
        custom_sensors = _read_custom_sensors(
            client, (dev.get("limits") or {}).get("sensors") or [])
        sysmap["uptime_ticks"] = _num(sysmap.get("uptime"))
        sysmap["uptime_seconds"] = round((sysmap["uptime_ticks"] or 0) / 100) if sysmap.get("uptime_ticks") else None
        sysmap["descr"] = str(descr or "")
        sysmap["name"] = str(sysmap.get("name") or "")
        sysmap["location"] = str(sysmap.get("location") or "")
        sysmap["contact"] = str(sysmap.get("contact") or "")
        sysmap["objectid"] = str(sysmap.get("objectid") or "")
        client.close()
        client = None
    except (SNMPError, OSError, ValueError, _DeadlineExceeded) as e:
        if client is not None:
            client.close()
        err = str(e) or "تعذر الاستعلام"
        with RUNTIME.snmp_lock:
            prev = RUNTIME.snmp_state.get(name)
            if prev:
                prev = dict(prev)
                prev.update({"at": now, "ok": False, "error": err})
            else:
                prev = {"at": now, "ok": False, "error": err, "summary": {}}
            RUNTIME.snmp_state[name] = prev
        _record_poll_result(name, False, now)
        return {"ok": False, "error": err, "at": now}

    # نقارن بآخر قراءة ناجحة حتى لو تخللها استعلام فاشل
    track_snmp_changes(dev, state_prev, sysmap.get("uptime_seconds"), interfaces, now)

    port_alerts = []
    prev_state = state_prev if state_prev.get("ok") else {}
    prev_interfaces = {r["name"]: r for r in (prev_state.get("interfaces") or [])}
    for row in interfaces:
        before = prev_interfaces.get(row["name"])
        if before and before.get("oper") == 1 and row.get("oper") != 1 and row.get("admin") == 1:
            key = row["name"]
            if not silent and _alert_ready("port_down", name, key):
                port_alerts.append(row)

    cpu_hits = int(state_prev.get("cpu_hits") or 0)
    cpu_warn = _dev_limit(dev, "cpu_warn",
                          _as_int(SNMP.get("cpu_warn", 85), 85, 1))
    if cpu is not None and cpu >= cpu_warn:
        cpu_hits += 1
    else:
        cpu_hits = 0
    if cpu_hits >= 2 and not silent and _alert_ready("high_cpu", name):
        log_event(now, name, dev["ip"], "high_cpu")
        notify(f"🔥 حمل معالج مرتفع: {name} ({dev['ip']})\n"
               f"CPU: {cpu}% (الحد {cpu_warn}%)\nالوقت: {now_str()}", "high_cpu")

    mem_pct = (memory or {}).get("pct")
    mem_hits = int(state_prev.get("mem_hits") or 0)
    mem_warn = _dev_limit(dev, "mem_warn",
                          _as_int(SNMP.get("mem_warn", 85), 85, 1))
    if isinstance(mem_pct, (int, float)) and mem_pct >= mem_warn:
        mem_hits += 1
    else:
        mem_hits = 0
    if mem_hits >= 2 and not silent and _alert_ready("high_mem", name):
        log_event(now, name, dev["ip"], "high_mem")
        notify(f"🧠 استخدام ذاكرة مرتفع: {name} ({dev['ip']})\n"
               f"الذاكرة: {mem_pct}% (الحد {mem_warn}%)\nالوقت: {now_str()}", "high_mem")

    rtt = dev.get("rtt")
    rtt_hits = int(state_prev.get("rtt_hits") or 0)
    rtt_warn = _dev_limit(dev, "rtt_warn",
                          _as_range(SNMP.get("rtt_warn", 200.0), 200.0, 1, 600000))
    if isinstance(rtt, (int, float)) and rtt >= rtt_warn:
        rtt_hits += 1
    else:
        rtt_hits = 0
    if rtt_hits >= 2 and not silent and _alert_ready("high_rtt", name):
        log_event(now, name, dev["ip"], "high_rtt")
        notify(f"🐢 تأخير اتصال مرتفع: {name} ({dev['ip']})\n"
               f"RTT: {round(rtt)} ms (الحد {round(rtt_warn)} ms)\nالوقت: {now_str()}",
               "high_rtt")

    sfp_min = _dev_limit(dev, "sfp_rx_min",
                         _as_range(SNMP.get("sfp_rx_min", -20.0), -20.0, -60, 10))
    prev_sfp = {r["name"]: r for r in (state_prev.get("sfp") or [])}
    for row in sfp:
        rx = row.get("rx")
        before = prev_sfp.get(row["name"]) or {}
        low_now = (row.get("rx_loss") or
                   (isinstance(rx, (int, float)) and -60 <= rx <= sfp_min))
        was_low = (before.get("rx_loss") or
                   (isinstance(before.get("rx"), (int, float)) and -60 <= before.get("rx") <= sfp_min))
        if low_now and not was_low and not silent and _alert_ready("sfp_low", name, row["name"]):
            log_event(now, name, dev["ip"], "sfp_low")
            notify(f"🔻 ضعف إشارة SFP: {name} ({dev['ip']})\n"
                   f"المنفذ: {row['name']} | الاستقبال: {rx} dBm (الحد {sfp_min} dBm)\n"
                   f"الوقت: {now_str()}", "sfp_low")

    prev_sensors = {r["name"]: r for r in (prev_state.get("sensors") or [])}
    sensor_alerts = []
    for row in custom_sensors:
        before = prev_sensors.get(row["name"]) or {}
        previous = before.get("state") or "unknown"
        current = row["state"]
        if previous == current:
            continue
        recovering = previous in ("warning", "critical") and current == "ok"
        key = ("recovered:" if recovering else "") + row["name"]
        if silent or not _alert_ready("custom_sensor", name, key):
            continue
        shown = row["value"]
        shown = "—" if shown is None else str(shown) + (row["unit"] or "")
        label = "✅ عاد مستشعر إلى الوضع الطبيعي" if recovering else "⚠️ تغيّر حالة مستشعر مخصص"
        sensor_alerts.append((label, row, previous, current, shown))
        log_event(now, name, dev["ip"], "custom_sensor")
        notify(f"{label}: {name} ({dev['ip']})\n"
               f"المستشعر: {row['name']} | القيمة: {shown} | "
               f"الحالة: {current} (كان {previous})\nالوقت: {now_str()}",
               "custom_sensor")

    _store_sensor_samples(now, name, custom_sensors)
    try:
        track_wifi(name, wifi, arp, now)
    except Exception as e:
        log(f"تعذر حفظ المتصلين بـ {name}: {e}")

    if port_alerts:
        log_event(now, name, dev["ip"], "port_down")
        lines = "\n".join(
            f"• {r['name']} — السرعة {r['speed']} Mbps" for r in port_alerts[:12])
        more = f"\n... و{len(port_alerts) - 12} منفذاً آخر" if len(port_alerts) > 12 else ""
        notify(f"🔌 سقط منفذ/منافذ في {name} ({dev['ip']})\n{lines}{more}\n"
               f"الوقت: {now_str()}", "port_down")

    history = RUNTIME.snmp_history.get(name)
    if history is None:
        history = deque(maxlen=_as_int(SNMP.get("history_points", 120), 120, 10))
        RUNTIME.snmp_history[name] = history
    history.append((now, total_in, total_out))

    up_ports = sum(1 for r in interfaces if r.get("oper") == 1)
    result = {
        "at": now, "ok": True, "error": "",
        "sys": sysmap, "vendor": vendor,
        "cpu": cpu, "cpu_hits": cpu_hits, "mem": memory,
        "mem_hits": mem_hits, "temp": temp,
        "interfaces": interfaces, "sfp": sfp, "wifi": wifi, "arp": arp,
        "sensors": custom_sensors, "rtt": rtt, "rtt_hits": rtt_hits,
        "limits": {"cpu_warn": cpu_warn, "mem_warn": mem_warn,
                   "rtt_warn": rtt_warn, "sfp_rx_min": sfp_min},
        "total": {"in_bps": total_in, "out_bps": total_out},
        "summary": {
            "at": now, "ok": True, "cpu": cpu, "mem_pct": mem_pct, "rtt": rtt,
            "temp": temp, "uptime": sysmap.get("uptime_seconds"),
            "sysname": sysmap.get("name") or "",
            "descr": sysmap.get("descr") or "",
            "vendor": vendor,
            "ports": len(interfaces), "ports_up": up_ports,
            "wifi": len(wifi), "sfp": len(sfp), "sensors": len(custom_sensors),
            "sensor_state": ("critical" if any(s["state"] == "critical" for s in custom_sensors)
                             else "warning" if any(s["state"] == "warning" for s in custom_sensors)
                             else "ok"),
            "in_bps": total_in, "out_bps": total_out,
            "max_temp": max([r.get("temp") for r in sfp if isinstance(r.get("temp"), (int, float))] or [temp or 0]) or None,
        },
    }
    with RUNTIME.snmp_lock:
        RUNTIME.snmp_state[name] = result
        RUNTIME.snmp_prev[name] = new_prev
    _record_poll_result(name, True, now)
    return result


def snmp_candidates():
    with LOCK:
        devs = [dict(d) for d in DEVS.values()]
    out = []
    for d in devs:
        mode = (d.get("snmp") or "auto").lower()
        if mode in ("off", "0", "no", "false"):
            continue
        kind = (d.get("kind") or "").lower()
        if mode in ("on", "1", "yes", "true"):
            out.append(d)
        elif kind not in ("internet", "isp", "dvr", "camera", "printer"):
            out.append(d)
    return out


def poll_all(force=False):
    if not (_get_snmp_on() if _get_snmp_on else SNMP_ON):
        return {"ok": False, "error": "SNMP متوقف من الإعدادات"}
    if not RUNTIME.snmp_poll_lock.acquire(False):
        return {"ok": False, "error": "استعلام SNMP قيد التنفيذ"}
    ok = 0
    queued = []
    skipped = 0
    try:
        devs = snmp_candidates()
        now = time.time()
        # التراجع يفرض هنا فقط: اليدوي/التشخيصي (force) يتجاوزه فوراً.
        queued = [(d["name"], d["ip"]) for d in devs
                  if force or _backoff_remaining(d["name"], now) <= 0]
        skipped = len(devs) - len(queued)
        with RUNTIME.snmp_lock:
            RUNTIME.snmp_poll_state.update({"running": True, "started": now,
                                    "finished": 0.0, "done": 0, "total": len(queued),
                                    "ok": 0, "error": "", "skipped_backoff": skipped})
        if queued:
            workers = int(_cfg_range("workers", 8, 1, 64))

            def one(item):
                try:
                    return poll_device(item[0], force=force)
                except Exception as exc:  # عزل استثناء جهاز عن بقية الدورة
                    log(f"خطأ غير متوقع في استعلام SNMP للجهاز {item[0]}: {exc}")
                    _record_poll_result(item[0], False)
                    return {"ok": False, "error": str(exc)[:300]}

            with ThreadPoolExecutor(max_workers=min(workers, len(queued))) as ex:
                futures = [ex.submit(one, item) for item in queued]
                for future in as_completed(futures):
                    result = future.result()
                    if result.get("ok"):
                        ok += 1
                    with RUNTIME.snmp_lock:
                        RUNTIME.snmp_poll_state["done"] += 1
                        RUNTIME.snmp_poll_state["ok"] = ok
        bump_status()
        return {"ok": True, "total": len(queued), "responded": ok,
                "skipped_backoff": skipped}
    finally:
        with RUNTIME.snmp_lock:
            RUNTIME.snmp_poll_state.update({"running": False,
                                            "finished": time.time(), "ok": ok})
        RUNTIME.snmp_poll_lock.release()


def snmp_loop():
    time.sleep(15)
    last = 0.0
    while True:
        try:
            if (_get_snmp_on() if _get_snmp_on else SNMP_ON):
                interval = _as_int(SNMP.get("poll_seconds", 60), 60, 10)
                if last == 0 or time.time() - last >= interval:
                    last = time.time()
                    refresh_router_names(last)
                    poll_all()
        except Exception as e:
            log(f"خطأ في استعلام SNMP: {e}")
        time.sleep(5)


def snmp_summary(name):
    with RUNTIME.snmp_lock:
        state = RUNTIME.snmp_state.get(name)
        if not state:
            return None
        summary = dict(state.get("summary") or {})
        summary["ok"] = bool(state.get("ok"))
        summary["error"] = state.get("error") or ""
        summary["at"] = state.get("at")
        return summary


def snmp_history(name):
    points = RUNTIME.snmp_history.get(name)
    if not points:
        return []
    return [[round(ts, 1), in_bps, out_bps] for ts, in_bps, out_bps in points]


def snmp_snapshot(name):
    with RUNTIME.snmp_lock:
        state = RUNTIME.snmp_state.get(name)
        if not state:
            return None
        return copy.deepcopy(state)
