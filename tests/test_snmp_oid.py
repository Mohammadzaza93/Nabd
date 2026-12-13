import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from snmp import _decode_oid, _enc_oid


def test_decode_oid_standard():
    # 1.3.6.1.2.1.1.1.0 -> 06 08 2B 06 01 02 01 01 01 00
    assert _decode_oid(bytes.fromhex('2b06010201010100')) == '1.3.6.1.2.1.1.1.0'


def test_decode_oid_multibyte_subidentifier():
    # OID 1.3.200.1 => first value 40*1+3=43 (0x2b), then 200 encoded as base-128: 0x81 0x48, then 1
    assert _decode_oid(bytes.fromhex('2b814801')) == '1.3.200.1'


def test_decode_oid_large_second_arc():
    # 2.999.1 => first value 40*2+999 = 1079 => base-128: 0x88 0x37, then 1
    assert _decode_oid(bytes.fromhex('883701')) == '2.999.1'


def test_enc_decode_roundtrip():
    oid = '1.3.6.1.4.1.99999.2.3'
    tlv = _enc_oid(oid)
    # strip tag/len for decode helper
    assert tlv[0] == 0x06
    ln = tlv[1]
    val = tlv[2:2+ln]
    assert _decode_oid(val) == oid
