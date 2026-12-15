# -*- coding: utf-8 -*-
"""Minimal CEP engine: dedup/suppress, correlation, simple patterns, context enrichment."""

from __future__ import annotations

import time
from collections import deque


class CEPEngine:
    def __init__(self, *, cfg_getter=None, now=None):
        self._cfg = cfg_getter or (lambda: {})
        self._now = now or time.time
        self.events = deque(maxlen=1000)      # recent normalized events
        self.situations = {}                  # key -> situation
        self.suppressed = 0
        self.deduped = 0
        self.correlated = 0

    def config(self):
        cfg = self._cfg() or {}
        c = cfg.get('cep') or {}
        return {
            'enabled': bool(c.get('enabled', True)),
            'dedup_window_seconds': max(10, int(c.get('dedup_window_seconds', 300) or 300)),
            'correlation_window_seconds': max(30, int(c.get('correlation_window_seconds', 300) or 300)),
            'suppress_flapping_seconds': max(30, int(c.get('suppress_flapping_seconds', 600) or 600)),
            'max_active_situations': max(50, int(c.get('max_active_situations', 500) or 500)),
        }

    def _key(self, ev):
        return f"{ev.get('kind','')}|{ev.get('name','')}|{ev.get('ip','')}"

    def _corr_key(self, ev):
        # correlate by parent/root or by kind+site-like name prefix; fallback to kind
        root = ev.get('root_cause') or ev.get('parent') or ev.get('name') or 'unknown'
        return f"{ev.get('kind','event')}::{root}"

    def process(self, event, *, context=None):
        cfg = self.config()
        now = float(self._now())
        ev = dict(event or {})
        ev.setdefault('ts', now)
        ev.setdefault('kind', 'event')
        ev.setdefault('name', '')
        ev.setdefault('ip', '')
        ctx = dict(context or {})
        # context enrichment
        for k in ('parent', 'kind_device', 'site', 'role', 'group'):
            if ctx.get(k) and not ev.get(k):
                ev[k] = ctx.get(k)
        if ctx.get('parent') and not ev.get('root_cause'):
            ev['root_cause'] = ctx.get('parent')
        ev['context'] = {k: v for k, v in ctx.items() if v not in (None, '', [])}

        if not cfg['enabled']:
            ev['cep'] = {'accepted': True, 'reason': 'disabled'}
            self.events.appendleft(ev)
            return ev

        key = self._key(ev)
        # dedup
        last_same = None
        for e in self.events:
            if self._key(e) == key:
                last_same = e
                break
        if last_same and (now - float(last_same.get('ts', 0))) < cfg['dedup_window_seconds']:
            self.deduped += 1
            ev['cep'] = {'accepted': False, 'action': 'dedup', 'reason': 'duplicate_within_window', 'window_s': cfg['dedup_window_seconds']}
            ev['dedup_of_ts'] = last_same.get('ts')
            self.events.appendleft(ev)
            return ev

        # flapping suppression: many same-kind events for same target in window
        window = cfg['suppress_flapping_seconds']
        recent_same = [e for e in self.events if self._key(e) == key and (now - float(e.get('ts', 0))) < window]
        if len(recent_same) >= 3:
            self.suppressed += 1
            ev['cep'] = {'accepted': True, 'action': 'suppress_noise', 'reason': 'flapping_suppressed', 'recent_count': len(recent_same), 'window_s': window}
        else:
            ev['cep'] = {'accepted': True, 'action': 'accept'}

        # correlation / situation
        corr_key = self._corr_key(ev)
        sit = self.situations.get(corr_key)
        if not sit or (now - float(sit.get('last_ts', 0))) > cfg['correlation_window_seconds']:
            sit = {
                'id': corr_key,
                'root_cause': ev.get('root_cause') or ev.get('parent') or ev.get('name'),
                'kind': ev.get('kind'),
                'first_ts': now,
                'last_ts': now,
                'count': 0,
                'children': [],
                'kinds': [],
                'suppressed': 0,
            }
            self.situations[corr_key] = sit
        sit['last_ts'] = now
        sit['count'] += 1
        if ev.get('name') and ev.get('name') not in sit['children']:
            sit['children'] = (sit['children'] + [ev.get('name')])[-20:]
        if ev.get('kind') and ev.get('kind') not in sit['kinds']:
            sit['kinds'] = (sit['kinds'] + [ev.get('kind')])[-10:]
        if ev['cep'].get('action') in ('suppress_noise', 'dedup'):
            sit['suppressed'] += 1
        ev['cep']['correlation_key'] = corr_key
        ev['cep']['situation_count'] = sit['count']
        self.correlated += 1

        # prune situations
        if len(self.situations) > cfg['max_active_situations']:
            # drop oldest
            for k in sorted(list(self.situations.keys()), key=lambda x: self.situations[x].get('last_ts',0))[: len(self.situations)-cfg['max_active_situations']]:
                self.situations.pop(k, None)

        self.events.appendleft(ev)
        return ev

    def status(self):
        now = float(self._now())
        cfg = self.config()
        active = []
        for s in self.situations.values():
            age = now - float(s.get('last_ts', now))
            if age <= cfg['correlation_window_seconds'] * 3:
                item = dict(s)
                item['age_seconds'] = round(age, 1)
                active.append(item)
        active.sort(key=lambda x: (-(x.get('count') or 0), -(x.get('last_ts') or 0)))
        recent = list(self.events)[:100]
        return {
            'ok': True,
            'enabled': cfg['enabled'],
            'config': cfg,
            'stats': {
                'events': len(self.events),
                'situations': len(active),
                'deduped': self.deduped,
                'suppressed': self.suppressed,
                'correlated': self.correlated,
            },
            'active_situations': active[:50],
            'recent_events': recent[:50],
        }
