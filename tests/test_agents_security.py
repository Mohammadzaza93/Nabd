import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import nabd


class FakeReq:
    def __init__(self, headers=None, args=None, json=None, remote_addr='127.0.0.1'):
        self.headers = headers or {}
        self.args = args or {}
        self._json = json or {}
        self.remote_addr = remote_addr
    def get_json(self, silent=True):
        return self._json


def setup_agents(tokens, allow_legacy=True):
    old_cfg = nabd.CFG
    old_devs = dict(nabd.DEVS)
    old_state = dict(nabd.AGENT_STATE)
    nabd.CFG = {'agents': {'enabled': True, 'tokens': tokens, 'allow_legacy_tokens': allow_legacy}}
    nabd.DEVS.clear()
    nabd.DEVS['cam1'] = {'name':'cam1','ip':'10.0.0.1','agent':'branch-1','raw':'unknown','eff':'unknown'}
    nabd.DEVS['cam2'] = {'name':'cam2','ip':'10.0.0.2','agent':'branch-2','raw':'unknown','eff':'unknown'}
    nabd.AGENT_STATE = {'agents':{}, 'last':None}
    return old_cfg, old_devs, old_state


def restore(state):
    old_cfg, old_devs, old_state = state
    nabd.CFG = old_cfg
    nabd.DEVS.clear(); nabd.DEVS.update(old_devs)
    nabd.AGENT_STATE.clear(); nabd.AGENT_STATE.update(old_state)


def test_bound_token_rejects_agent_mismatch():
    st = setup_agents([{'name':'branch-1','token':'tok1'}])
    try:
        req = FakeReq(headers={'Authorization':'Bearer tok1','X-Nabd-Agent-Name':'branch-2'})
        res = nabd.agent_get_config(req)
        assert isinstance(res, tuple) and res[1] == 403
        body, code = nabd.agent_ingest(req, {'agent':'branch-2','devices':[{'name':'cam2','ip':'10.0.0.2','up':False}]})
        assert code == 403
        assert nabd.DEVS['cam2']['eff'] == 'unknown'
    finally:
        restore(st)


def test_bound_token_allows_own_agent_and_enforces_device_ownership():
    st = setup_agents([{'name':'branch-1','token':'tok1'}])
    try:
        req2 = FakeReq(headers={'Authorization':'Bearer tok1'}, args={'agent':'branch-1'})
        res = nabd.agent_get_config(req2)
        assert res['ok'] is True
        assert all(d['name']=='cam1' for d in res['devices'])
        req3 = FakeReq(headers={'Authorization':'Bearer tok1'}, json=None)
        out = nabd.agent_ingest(req3, {'agent':'branch-1','devices':[{'name':'cam1','ip':'10.0.0.1','up':True,'rtt_ms':5},{'name':'cam2','ip':'10.0.0.2','up':False}]})
        assert out['ok'] is True
        assert out['updated'] == 1
        assert ('cam2' in out['denied'] or '10.0.0.2' in out['denied'])
        assert nabd.DEVS['cam1']['eff'] == 'up'
        assert nabd.DEVS['cam2']['eff'] == 'unknown'
    finally:
        restore(st)


def test_legacy_token_requires_device_ownership_when_enabled():
    st = setup_agents(['legacytok'], allow_legacy=True)
    try:
        req = FakeReq(headers={'Authorization':'Bearer legacytok'}, args={'agent':'branch-1'})
        res = nabd.agent_get_config(req)
        assert res['ok'] is True
        assert [d['name'] for d in res['devices']] == ['cam1']
        out = nabd.agent_ingest(FakeReq(headers={'Authorization':'Bearer legacytok'}), {'agent':'branch-1','devices':[{'name':'cam2','ip':'10.0.0.2','up':False}]})
        assert out['updated'] == 0
        assert nabd.DEVS['cam2']['eff'] == 'unknown'
    finally:
        restore(st)


def test_legacy_token_rejected_when_disabled():
    st = setup_agents(['legacytok'], allow_legacy=False)
    try:
        req = FakeReq(headers={'Authorization':'Bearer legacytok'}, args={'agent':'branch-1'})
        res = nabd.agent_get_config(req)
        assert isinstance(res, tuple) and res[1] == 401
        body, code = nabd.agent_ingest(FakeReq(headers={'Authorization':'Bearer legacytok'}), {'agent':'branch-1','devices':[{'name':'cam1','ip':'10.0.0.1','up':True}]})
        assert code == 401
        assert nabd.DEVS['cam1']['eff'] == 'unknown'
    finally:
        restore(st)
