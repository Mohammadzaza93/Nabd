# -*- coding: utf-8 -*-
"""وحدات الفحص. كل وحدة ترث BaseProbe وتعيد ProbeResult موحّدة."""

from .base import BaseProbe, ProbeResult
from .http import HttpProbe
from .ping import PingProbe
from .snmp import SnmpProbe

__all__ = ["BaseProbe", "ProbeResult", "HttpProbe", "PingProbe", "SnmpProbe"]
