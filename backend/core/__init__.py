# -*- coding: utf-8 -*-
"""منطق القرار: حالة الأجهزة، التنبيهات، ومنع الإزعاج."""

from .alerts import FailureTracker, Transition

__all__ = ["FailureTracker", "Transition"]
