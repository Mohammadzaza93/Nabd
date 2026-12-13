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


class SeqSock:
    def __init__(self, packets):
        self.packets = list(packets)
        self.timeout = None
    def settimeout(self, t):
        self.timeout = t
    def sendto(self, packet, addr):
        pass
    def recvfrom(self, n):
        if not self.packets:
            raise socket.timeout
        return self.packets.pop(0)
    def close(self):
        pass


def test_recv_response_ignores_wrong_source_and_accepts_expected(monkeypatch):
    c = snmp.SNMPClient('host.example', community='public', timeout=0.1, retries=0)
    # minimal fake parsed response structure
    # _recv_response expects to parse TLVs; easier to monkeypatch parser functions
    def fake_parse_tlv(data, pos):
        # return (tag, msg, endpos) in sequence to satisfy function
        # called for outer seq, version, community, pdu, reqid, err, idx, varbindlist, varbind, oid, value
        return (0x30, b'', 0)
    # Instead of complex parsing monkeypatch, test by providing one bad source then one good source
    # and monkeypatch the internal parsing to return a valid response when called.
    good = b'GOOD'
    sock = SeqSock([ (good, ('203.0.113.9', 161)), (good, ('198.51.100.10', 162)), (good, ('198.51.100.10', 161)) ])
    c._sock = sock
    c._sock_family = socket.AF_INET

    calls = {'n': 0}
    def fake_parse_tlv(data, pos):
        calls['n'] += 1
        # outer
        if calls['n'] == 1: return (0x30, b'X', len(data))
        if calls['n'] == 2: return (0x02, b'\x00', 0)  # version
        if calls['n'] == 3: return (0x04, b'public', 0) # community
        if calls['n'] == 4: return (snmp.PDU_RESPONSE, b'PDU', 0)
        if calls['n'] == 5: return (0x02, b'\x07', 0) # reqid 7
        if calls['n'] == 6: return (0x02, b'\x00', 0) # err
        if calls['n'] == 7: return (0x02, b'\x00', 0) # idx
        if calls['n'] == 8: return (0x30, b'V', 0) # varbind list
        if calls['n'] == 9: return (0x30, b'B', 2) # varbind
        if calls['n'] == 10: return (0x06, b'\x2b\x06\x01', 0) # oid
        if calls['n'] == 11: return (0x04, b'hi', 0) # value
        return (0x00, b'', 0)
    monkeypatch.setattr(snmp, '_parse_tlv', fake_parse_tlv)
    monkeypatch.setattr(snmp, '_decode_int', lambda b: 7 if b == b'\x07' else 0)
    monkeypatch.setattr(snmp, '_decode_oid', lambda b: '1.3.6.1')
    monkeypatch.setattr(snmp, '_decode_value', lambda t, b: 'hi')

    err, vbs = c._recv_response(7, expected_ip='198.51.100.10', expected_port=161, sock=sock)
    assert err == 0
    assert vbs == [('1.3.6.1', 'hi')]
    # first two packets were ignored (wrong ip, wrong port), third accepted
    assert calls['n'] >= 11


def test_recv_response_parses_real_packet_and_filters_source(monkeypatch):
    c = snmp.SNMPClient('host.example', community='public', timeout=0.1, retries=0)
    req_id = 77
    # Build real SNMPv2c response packet
    varbind = snmp._tlv(0x30, snmp._enc_oid('1.3.6.1.2.1.1.1.0') + snmp._enc_octets('sysname'))
    pdu = snmp._tlv(snmp.PDU_RESPONSE, snmp._enc_int(req_id) + snmp._enc_int(0) + snmp._enc_int(0) + snmp._tlv(0x30, varbind))
    packet = snmp._tlv(0x30, snmp._enc_int(1) + snmp._enc_octets('public') + pdu)
    sock = SeqSock([
        (packet, ('203.0.113.9', 161)),   # wrong IP
        (packet, ('198.51.100.10', 162)), # wrong port
        (packet, ('198.51.100.10', 161)), # correct
    ])
    c._sock = sock
    c._sock_family = socket.AF_INET
    err, vbs = c._recv_response(req_id, expected_ip='198.51.100.10', expected_port=161, sock=sock)
    assert err == 0
    assert vbs[0][0] == '1.3.6.1.2.1.1.1.0'
    assert vbs[0][1] == 'sysname'
    assert sock.packets == []
