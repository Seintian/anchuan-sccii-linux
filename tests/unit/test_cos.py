"""Unit tests for COS (0xF7) and ExecuteCmd (0xF8) tunneling."""

from __future__ import annotations

import pytest

from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.protocol.cos import (
    CosApdu,
    build_cos_cdb,
    build_execute_cmd_cdb,
    execute_vendor_cmd,
    parse_cos_response,
    send_cos_cmd,
)
from anchuan_sccii.transport.mock import MockScsiTransport


def test_cos_apdu_serialization() -> None:
    apdu = CosApdu(cla=0x00, ins=0xA4, p1=0x04, p2=0x00, data=b"\x01\x02", le=256)
    assert apdu.to_bytes() == bytes([0x00, 0xA4, 0x04, 0x00, 0x02, 0x01, 0x02, 0x00])

    apdu_no_data = CosApdu(cla=0x80, ins=0xCA, p1=0x00, p2=0x01)
    assert apdu_no_data.to_bytes() == bytes([0x80, 0xCA, 0x00, 0x01])

    with pytest.raises(ProtocolError):
        CosApdu(cla=0x00, ins=0x00, data=b"x" * 256).to_bytes()

    with pytest.raises(ProtocolError):
        CosApdu(cla=0x00, ins=0x00, le=300).to_bytes()


def test_cos_and_execute_cdbs() -> None:
    cos_cdb = build_cos_cdb()
    assert len(cos_cdb) == 16
    assert cos_cdb == b"\xf7" + b"\x00" * 15

    exec0 = build_execute_cmd_cdb(flag=0)
    assert len(exec0) == 12
    assert exec0 == b"\xf8" + b"\x00" * 11

    exec1 = build_execute_cmd_cdb(flag=1)
    assert exec1[0] == 0xF8
    assert exec1[6] == 0x57


def test_parse_cos_response() -> None:
    resp = parse_cos_response(b"\xde\xad\x90\x00" + b"\x00" * 20)
    assert resp.data == b"\xde\xad"
    assert resp.sw == 0x9000
    assert resp.ok is True

    err = parse_cos_response(b"\x6a\x82\x00\x00")
    assert err.sw == 0x6A82
    assert err.ok is False

    # ISO 7816-4 6X00 status words with trailing zero padding must preserve SW2=0x00
    for sw1 in (0x61, 0x62, 0x63, 0x67, 0x6A, 0x6C, 0x6D, 0x6E, 0x6F):
        standalone = parse_cos_response(bytes([sw1, 0x00, 0x00, 0x00]))
        assert standalone.data == b""
        assert standalone.sw == (sw1 << 8)
        assert standalone.ok is False

        with_data = parse_cos_response(b"\xaa\xbb" + bytes([sw1, 0x00, 0x00, 0x00]))
        assert with_data.data == b"\xaa\xbb"
        assert with_data.sw == (sw1 << 8)

    with pytest.raises(ProtocolError):
        parse_cos_response(b"\x00")

    with pytest.raises(ProtocolError):
        CosApdu(cla=0x100, ins=0x00).to_bytes()
    with pytest.raises(ProtocolError):
        CosApdu(cla=0x00, ins=0x00, le=0).to_bytes()
    with pytest.raises(ProtocolError):
        build_execute_cmd_cdb(flag=0x57)


def test_send_cos_and_execute_on_mock() -> None:
    mock = MockScsiTransport()
    mock.open()
    try:
        apdu = CosApdu(cla=0x00, ins=0x84, p1=0x00, p2=0x00, le=8)
        cos_resp = send_cos_cmd(mock, apdu, resp_len=64)
        assert cos_resp.ok is True
        assert cos_resp.data == apdu.to_bytes()

        exec_resp = execute_vendor_cmd(mock, b"PING", flag=1)
        assert len(exec_resp) == 512
        assert exec_resp.startswith(b"OK:PING")
    finally:
        mock.close()
