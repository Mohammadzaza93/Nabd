# -*- coding: utf-8 -*-
"""فحص ICMP عبر أداة النظام، مع مهلة صارمة وتنفيذ غير حاجز."""

from __future__ import annotations

import asyncio
import contextlib
import locale
import platform
import re
import subprocess
from typing import Any, List

from .base import BaseProbe, ProbeResult

RTT_RE = re.compile(r"(?:time|زمن|الزمن)[=<>\s]*([\d.,]+)\s*ms", re.I)
IS_WIN = platform.system().lower().startswith("win")
OUTPUT_ENCODING = locale.getpreferredencoding(False) or "utf-8"


class PingProbe(BaseProbe):
    """يفحص عنواناً واحداً مرة واحدة ويقيس زمن الرحلة.

    ينفّذ كل فحص في عملية مستقلة غير حاجزة بدل مسبح خيوط مشترك. هذا يضمن أن
    المهلة تبدأ عند الفحص الفعلي لا أثناء انتظار الدور خلف خيوط محدودة، فلا
    تظهر أجهزة سليمة كأنها متوقفة عند فحص مئات الأجهزة بالتوازي.
    """

    name = "ping"

    async def probe(self, target: str, **options: Any) -> ProbeResult:
        target = str(target)
        try:
            process = await self._spawn(self._command(target))
        except (OSError, NotImplementedError, RuntimeError) as exc:
            # بيئة لا تدعم العمليات غير المتزامنة (نادرة): نعود للخيط مع
            # مهلة مستقلة حتى لا يتأثر الفحص بانتظار الدور.
            return await self._probe_in_thread(target, str(exc))

        try:
            output, _ = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout)
        except asyncio.TimeoutError:
            await self._terminate(process)
            return ProbeResult.failure(
                target, f"انتهت مهلة Ping بعد {self.timeout:.1f}ث")
        except asyncio.CancelledError:
            await self._terminate(process)
            raise
        except Exception as exc:
            await self._terminate(process)
            return ProbeResult.failure(target, str(exc))

        text = (output or b"").decode(OUTPUT_ENCODING, errors="replace")
        ok = process.returncode == 0
        if IS_WIN and ok and "TTL=" not in text.upper():
            ok = False
        if not ok:
            return ProbeResult.failure(target)

        rtt = None
        match = RTT_RE.search(text)
        if match:
            try:
                rtt = float(match.group(1).replace(",", "."))
            except ValueError:
                rtt = None
        return ProbeResult(
            target=target,
            status="up",
            latency_ms=rtt if rtt is not None else 1.0,
            metrics={"rtt_ms": rtt if rtt is not None else 1.0},
        )

    def _command(self, target: str) -> List[str]:
        """يبني أمر ping المناسب للنظام. منفصل لتسهيل الاختبار."""
        if IS_WIN:
            return ["ping", "-n", "1", "-w",
                    str(int(self.timeout * 1000)), target]
        return ["ping", "-c", "1", "-W",
                str(max(1, int(round(self.timeout)))), target]

    async def _spawn(self, cmd: List[str]):
        """يشغّل العملية دون حجب حلقة الأحداث."""
        return await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            creationflags=(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                           if IS_WIN else 0),
        )

    async def _terminate(self, process) -> None:
        """يقتل عملية تجاوزت المهلة وينتظر خروجها بلا استثناءات."""
        with contextlib.suppress(ProcessLookupError, OSError):
            process.kill()
        with contextlib.suppress(ProcessLookupError, OSError):
            await process.wait()

    async def _probe_in_thread(self, target: str, reason: str) -> ProbeResult:
        """مسار احتياطي لبيئات لا تدعم العمليات غير المتزامنة."""
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(self._probe_sync, target),
                timeout=self.timeout,
            )
        except asyncio.TimeoutError:
            return ProbeResult.failure(
                target, f"انتهت مهلة Ping بعد {self.timeout:.1f}ث")
        except Exception as exc:
            return ProbeResult.failure(target, str(exc) or reason)

    def _probe_sync(self, target: str) -> ProbeResult:
        """نسخة حاجزة تُستخدم فقط كمسار احتياطي."""
        cmd = self._command(target)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if IS_WIN else 0
        try:
            process = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except subprocess.TimeoutExpired:
            return ProbeResult.failure(target, f"انتهت مهلة Ping بعد {self.timeout:.1f}ث")
        except OSError as exc:
            return ProbeResult.failure(target, str(exc))

        output = process.stdout or ""
        ok = process.returncode == 0
        if IS_WIN and ok and "TTL=" not in output.upper():
            ok = False
        if not ok:
            return ProbeResult.failure(target)

        rtt = None
        match = RTT_RE.search(output)
        if match:
            try:
                rtt = float(match.group(1).replace(",", "."))
            except ValueError:
                rtt = None
        return ProbeResult(
            target=target,
            status="up",
            latency_ms=rtt if rtt is not None else 1.0,
            metrics={"rtt_ms": rtt if rtt is not None else 1.0},
        )
