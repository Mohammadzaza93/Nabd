# -*- coding: utf-8 -*-
"""عميل SNMPv3 اختياري عبر pysnmp (مكتبة مجانية مفتوحة المصدر، رخصة BSD).

يكشف نفس الواجهة المستخدمة من nabd.py لعميل v2c (get / get_one / walk / close)
حتى لا يتغير باقي الكود. لا يُستورد pysnmp إلا عند استخدام هذا العميل فعلياً،
فتبقى المنصة تعمل بلا اعتماديات إضافية في وضع v2c.

التثبيت عند الحاجة: pip install pysnmp
"""
from __future__ import annotations

import asyncio

from snmp import SNMPError

AVAILABLE = False
AUTH_PROTOCOLS = {}
PRIV_PROTOCOLS = {}

try:  # pragma: no cover - يعتمد على وجود الحزمة
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
        UsmUserData, bulk_walk_cmd, get_cmd,
        usmHMACMD5AuthProtocol, usmHMACSHAAuthProtocol,
        usmHMAC128SHA224AuthProtocol, usmHMAC192SHA256AuthProtocol,
        usmHMAC256SHA384AuthProtocol, usmHMAC384SHA512AuthProtocol,
        usmDESPrivProtocol, usm3DESEDEPrivProtocol,
        usmAesCfb128Protocol, usmAesCfb192Protocol, usmAesCfb256Protocol,
    )
    AVAILABLE = True
    AUTH_PROTOCOLS = {
        "md5": usmHMACMD5AuthProtocol,
        "sha": usmHMACSHAAuthProtocol, "sha1": usmHMACSHAAuthProtocol,
        "sha224": usmHMAC128SHA224AuthProtocol,
        "sha256": usmHMAC192SHA256AuthProtocol,
        "sha384": usmHMAC256SHA384AuthProtocol,
        "sha512": usmHMAC384SHA512AuthProtocol,
    }
    PRIV_PROTOCOLS = {
        "des": usmDESPrivProtocol, "3des": usm3DESEDEPrivProtocol,
        "aes": usmAesCfb128Protocol, "aes128": usmAesCfb128Protocol,
        "aes192": usmAesCfb192Protocol, "aes256": usmAesCfb256Protocol,
    }
except ImportError:
    pass


def _plain(value):
    """يحوّل قيمة pysnmp إلى نص/رقم بسيط كما يفعل عميل v2c."""
    if value is None:
        return None
    try:
        text = value.prettyPrint()
    except Exception:
        return None
    return text


class SNMPv3Client:
    """عميل SNMPv3 بواجهة SNMPClient نفسها."""

    def __init__(self, host, user, auth_key="", priv_key="", auth_protocol="sha",
                 priv_protocol="aes128", security_level="authPriv", port=161,
                 timeout=2.0, retries=1):
        if not AVAILABLE:
            raise SNMPError("SNMPv3 يتطلب حزمة pysnmp: pip install pysnmp")
        self.host = str(host)
        self.port = int(port)
        self.timeout = float(timeout)
        self.retries = int(retries)
        user = str(user or "")
        if not user:
            raise SNMPError("SNMPv3: اسم المستخدم مطلوب")
        auth_protocol = str(auth_protocol or "sha").lower()
        priv_protocol = str(priv_protocol or "aes128").lower()
        level = str(security_level or "authPriv").lower().replace("_", "")
        auth_proto = AUTH_PROTOCOLS.get(auth_protocol, usmHMACSHAAuthProtocol)
        priv_proto = PRIV_PROTOCOLS.get(priv_protocol, usmAesCfb128Protocol)
        if level in ("noauthnopriv", "none", "noauth"):
            self.user_data = UsmUserData(user)
        elif level in ("authnopriv", "auth"):
            self.user_data = UsmUserData(user, auth_key or "",
                                        authProtocol=auth_proto)
        else:
            self.user_data = UsmUserData(user, auth_key or "", priv_key or "",
                                        authProtocol=auth_proto,
                                        privProtocol=priv_proto)

    async def _target(self):
        return await UdpTransportTarget.create(
            (self.host, self.port), timeout=self.timeout, retries=self.retries)

    async def _get(self, oids):
        target = await self._target()
        err_ind, err_stat, err_idx, vbs = await get_cmd(
            SnmpEngine(), self.user_data, target, ContextData(),
            *[ObjectType(ObjectIdentity(str(o))) for o in oids])
        if err_ind:
            raise SNMPError(str(err_ind))
        if err_stat:
            raise SNMPError(f"{err_stat.prettyPrint()} at {err_idx}")
        out = {}
        for oid, val in vbs:
            plain = _plain(val)
            if plain is not None:
                out[str(oid)] = plain
        return out

    def get(self, oids):
        oids = list(oids)
        if not oids:
            return {}
        return asyncio.run(self._get(oids))

    def get_one(self, oid, default=None):
        return self.get([oid]).get(str(oid), default)

    async def _walk(self, base, max_rows):
        target = await self._target()
        out = {}
        async for err_ind, err_stat, _err_idx, vbs in bulk_walk_cmd(
                SnmpEngine(), self.user_data, target, ContextData(),
                ObjectType(ObjectIdentity(str(base)))):
            if err_ind:
                raise SNMPError(str(err_ind))
            if err_stat:
                break
            for oid, val in vbs:
                plain = _plain(val)
                if plain is not None:
                    out[str(oid)] = plain
            if max_rows and len(out) >= max_rows:
                break
        return out

    def walk(self, base, max_rows=5000, bulk=True):
        return asyncio.run(self._walk(base, max_rows))

    def close(self):
        pass
