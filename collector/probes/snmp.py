# -*- coding: utf-8 -*-
"""فحص SNMPv2c موحّد يعتمد على عميل نبض الحالي."""

from __future__ import annotations

import asyncio
from typing import Any

from .base import BaseProbe, ProbeResult

try:  # يعمل عند استيراد الحزمة من جذر المشروع أو من حزمة مثبّتة
    from snmp import SNMPClient
except ImportError:  # pragma: no cover - مسار احتياطي عند تغيير التغليف
    SNMPClient = None  # type: ignore[assignment]


SYS_UPTIME_OID = "1.3.6.1.2.1.1.3.0"


class SnmpProbe(BaseProbe):
    """يقرأ OID واحداً ويُعيد القيمة كـ metric داخل ProbeResult."""

    name = "snmp"

    async def probe(self, target: str, **options: Any) -> ProbeResult:
        if SNMPClient is None:
            return ProbeResult.failure(str(target), "عميل SNMP غير متاح")
        oid = str(options.get("oid") or SYS_UPTIME_OID)
        community = str(options.get("community") or "public")
        port = int(options.get("port") or 161)
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(self._probe_sync, str(target), oid, community, port),
                timeout=self.timeout,
            )
        except asyncio.TimeoutError:
            return ProbeResult.failure(str(target), f"انتهت مهلة SNMP بعد {self.timeout:.1f}ث")
        except Exception as exc:
            return ProbeResult.failure(str(target), str(exc))

    def _probe_sync(self, target: str, oid: str, community: str, port: int) -> ProbeResult:
        client = SNMPClient(
            target,
            community=community,
            port=port,
            timeout=self.timeout,
            retries=0,
            version=1,
        )
        try:
            values = client.get([oid])
        finally:
            client.close()
        value = values.get(oid)
        if value is None:
            return ProbeResult.failure(target, "لا توجد استجابة للـ OID المطلوب")
        return ProbeResult(
            target=target,
            status="up",
            metrics={"oid": oid, "value": value},
        )
