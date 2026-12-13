import os, sys, socket
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import snmp


class FakeSock:
    def __init__(self):
        self.family = None
        self.sent = []
        self.timeout = None
        self.closed = False
    def settimeout(self, t):
        self.timeout = t
    def sendto(self, packet, addr):
        self.sent.append((packet, addr))
    def recvfrom(self, n):
        # return a minimal invalid packet? we'll not use transact end-to-end; easier test _recv_response directly
        raise socket.timeout
    def close(self):
        self.closed = True


def test_transact_uses_resolved_ipv6_socket_for_send_and_recv(monkeypatch):
    created = []
    def fake_socket(family, stype, proto=0):
        s = FakeSock(); s.family = family; created.append(s); return s
    monkeypatch.setattr(snmp.socket, 'socket', fake_socket)
    monkeypatch.setattr(snmp.socket, 'getaddrinfo', lambda host, port, *a, **k: [(socket.AF_INET6, socket.SOCK_DGRAM, 0, '', ('2001:db8::5', port, 0, 0))])

    c = snmp.SNMPClient('printer.example.local', community='public', timeout=0.1, retries=0)
    seen = {}
    def fake_recv(req_id, expected_ip=None, expected_port=None, sock=None):
        seen['sock'] = sock
        seen['expected_ip'] = expected_ip
        seen['expected_port'] = expected_port
        return 0, []
    monkeypatch.setattr(c, '_recv_response', fake_recv)

    # call transact with dummy packet
    req_id, packet = c._packet(snmp.PDU_GET, ['1.3.6.1.2.1.1.1.0'])
    c._transact(req_id, packet)

    assert len(created) == 1
    assert created[0].family == socket.AF_INET6
    assert created[0].sent[0][1] == ('2001:db8::5', 161)
    assert seen['sock'] is created[0]
    assert seen['expected_ip'] == '2001:db8::5'
    assert seen['expected_port'] == 161
