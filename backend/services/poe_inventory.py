# -*- coding: utf-8 -*-
"""PoE port inventory parsing and fail-closed verification (SEC-103).

PoE cycling is physically disruptive: powering the wrong port can take down a
switch, a different camera, or a whole VLAN.  Before we ever build a RouterOS
command we must prove that the requested port exists on the *parent* device and
that it actually supports PoE.

Two trusted sources are supported:

* ``parent['poe_ports']`` – an operator-maintained list (CSV or YAML list) of
  ports known to be PoE-capable.  This is the safest option.
* A live query – the raw text of ``/interface/ethernet/poe/print`` (or
  ``/interface/ethernet/print detail``).  The caller supplies a ``live_query``
  callable so this module never opens a network connection itself; tests can
  inject canned RouterOS output.

If neither source can prove the port, verification fails closed unless the
operator explicitly set ``auto_remediation.allow_unverified_poe_port = true``.
"""
from __future__ import annotations

import re

__all__ = [
    "PoeInventoryError",
    "normalize_ports",
    "parse_routeros_poe_ports",
    "trusted_ports",
    "verify_poe_port",
]

_PORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-/]{0,63}$")

# name="ether1" / name=ether1 ; poe-out=auto-on / poe-out="auto-on"
_NAME_RE = re.compile(r'\bname=(?:"([^"]+)"|([^\s]+))')
_POE_RE = re.compile(r'\bpoe-out=(?:"([^"]*)"|([^\s]+))', re.IGNORECASE)
_FLAGS_RE = re.compile(r"^\s*\d+\s+([A-Za-z]*)\s")


class PoeInventoryError(ValueError):
    """Raised when a port inventory is malformed."""


def _clean_port(value):
    text = str(value or "").strip()
    if not text or not _PORT_RE.fullmatch(text):
        return None
    return text


def normalize_ports(value):
    """Normalise a CSV string / list into a sorted list of valid port names.

    Invalid tokens are dropped (never echoed back), duplicates removed.
    """
    if value is None:
        return []
    if isinstance(value, str):
        # Comma/newline separated CSV.  Do NOT split on spaces: a token with an
        # embedded space ("bad port") must be rejected as a whole, not trimmed
        # into a bogus valid-looking name.
        tokens = re.split(r"[,\n]+", value)
    elif isinstance(value, (list, tuple, set)):
        tokens = list(value)
    else:
        tokens = [value]
    ports = []
    for token in tokens:
        clean = _clean_port(token)
        if clean and clean not in ports:
            ports.append(clean)
    return sorted(ports)


def _records(text):
    """Split RouterOS ``print`` output into logical records.

    RouterOS prints one row per line for terse output, but ``print detail``
    wraps a record across several indented lines.  We treat a new record as
    starting when a line begins with an index (`` 0  R ...``) and otherwise
    append to the current record.
    """
    records = []
    current = []
    for raw in str(text or "").splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        starts = bool(re.match(r"^\s*\d+\s", line)) or bool(_FLAGS_RE.match(line))
        if starts and current:
            records.append("\n".join(current))
            current = []
        current.append(line)
    if current:
        records.append("\n".join(current))
    return records


def parse_routeros_poe_ports(text):
    """Parse RouterOS PoE output into ``{port: poe-out-value}``.

    Only records that mention ``name=`` **and** ``poe-out=`` are returned, i.e.
    only ports the device reports as PoE interfaces.  A disabled/inactive flag
    is preserved as ``poe_out`` value so callers can decide.
    """
    out = {}
    for record in _records(text):
        name_match = _NAME_RE.search(record)
        if not name_match:
            continue
        port = _clean_port(name_match.group(1) or name_match.group(2))
        if not port:
            continue
        poe_match = _POE_RE.search(record)
        if not poe_match:
            # No poe-out property -> not a PoE-capable interface; do not advertise.
            continue
        poe_value = str(poe_match.group(1) or poe_match.group(2) or "").strip().lower()
        out[port] = poe_value
    return out


def trusted_ports(parent):
    """Return the trusted PoE port list stored on the parent device dict."""
    if not isinstance(parent, dict):
        return []
    return normalize_ports(parent.get("poe_ports"))


def _port_is_capable(poe_value):
    """Return True unless the device explicitly says PoE is off/unsupported."""
    text = str(poe_value or "").strip().lower()
    if text in ("", "off", "disabled", "no", "none", "false", "n/a"):
        # An empty value means "listed but state unknown" -> not proven capable.
        return False
    return True


def verify_poe_port(parent, port, cfg=None, *, live_query=None):
    """Fail-closed proof that ``port`` exists and supports PoE on ``parent``.

    Returns a dict::

        {'ok': bool, 'source': 'trusted'|'live'|'override'|'none',
         'reason': str, 'ports': [...]}

    ``live_query`` is an optional zero-argument callable returning raw RouterOS
    text.  It is never invoked by this module on its own.
    """
    clean = _clean_port(port)
    if not clean:
        return {"ok": False, "source": "none", "reason": "invalid port name", "ports": []}

    ar = (cfg.get("auto_remediation") or {}) if isinstance(cfg, dict) else {}
    allow_unverified = bool(ar.get("allow_unverified_poe_port", False))

    ports = trusted_ports(parent)
    if ports:
        if clean not in ports:
            return {
                "ok": False,
                "source": "trusted",
                "reason": f"port not in trusted PoE inventory: {clean}",
                "ports": ports,
            }
        return {"ok": True, "source": "trusted", "reason": "trusted inventory", "ports": ports}

    # No trusted inventory: try a live, read-only query if the caller supplied one.
    if callable(live_query):
        try:
            text = live_query()
        except Exception as e:  # noqa: BLE001 - any failure is fail-closed
            return {
                "ok": False,
                "source": "live",
                "reason": f"live query failed: {str(e)[:160]}",
                "ports": [],
            }
        live_ports = parse_routeros_poe_ports(text)
        if clean not in live_ports:
            return {
                "ok": False,
                "source": "live",
                "reason": f"port not reported by live PoE inventory: {clean}",
                "ports": sorted(live_ports),
            }
        if not _port_is_capable(live_ports.get(clean)):
            return {
                "ok": False,
                "source": "live",
                "reason": f"port does not report PoE capability: {clean}",
                "ports": sorted(live_ports),
            }
        return {
            "ok": True,
            "source": "live",
            "reason": "live inventory",
            "ports": sorted(live_ports),
        }

    if allow_unverified:
        return {
            "ok": True,
            "source": "override",
            "reason": "allow_unverified_poe_port override",
            "ports": [],
        }

    return {
        "ok": False,
        "source": "none",
        "reason": (
            "parent PoE port inventory not verified "
            "(set parent.poe_ports or auto_remediation.allow_unverified_poe_port=true)"
        ),
        "ports": [],
    }
