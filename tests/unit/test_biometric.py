"""Unit tests for DiskImage.dll biometric ExecuteCmd_ext (0xF8) & GetSN (0xFC 0x04) commands."""

from __future__ import annotations

import pytest

from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.protocol.biometric import (
    BIO_OP_DETECT_FINGER,
    ENROLL_PRESS_COUNT,
    FINGER_IMAGE_SIZE,
    MAX_ENROLLED_FINGERS,
    capture_finger_image_poll,
    detect_finger,
    execute_cmd_ext,
    parse_execute_ext_frame,
    pass_through_cmd,
    read_finger_image_chunk,
    reboot_device,
    verify_auth_status,
)
from anchuan_sccii.protocol.cdb import build_get_sn
from anchuan_sccii.transport.base import DataDirection, ScsiResponse
from anchuan_sccii.transport.mock import MockScsiTransport


def test_build_get_sn_and_mock_response() -> None:
    cmd = build_get_sn()
    assert cmd.cdb == b"\xfc\x04" + b"\x00" * 10
    assert cmd.direction == DataDirection.IN
    assert cmd.data_in_len == 16

    t = MockScsiTransport()
    t.open()
    resp = t.execute(cmd.cdb, direction=cmd.direction, data_in_len=cmd.data_in_len)
    assert resp.ok
    assert resp.data == b"4B7D0C4B0103B3F4"


def test_parse_execute_ext_frame_validation() -> None:
    assert parse_execute_ext_frame(b"\x00\x03abc\x00\x00") == b"abc"
    with pytest.raises(ProtocolError, match="too short"):
        parse_execute_ext_frame(b"\x00")
    with pytest.raises(ProtocolError, match="exceeds buffer"):
        parse_execute_ext_frame(b"\x01\x00short")


def test_biometric_commands_against_mock() -> None:
    assert MAX_ENROLLED_FINGERS == 10
    assert ENROLL_PRESS_COUNT == 6
    assert FINGER_IMAGE_SIZE == 25_600

    t = MockScsiTransport()
    t.open()

    fp = detect_finger(t)
    assert fp.status == 0
    assert fp.finger_present is True
    assert t.history[-2].data_out == bytes([BIO_OP_DETECT_FINGER])

    auth_resp = verify_auth_status(t)
    assert auth_resp.ok

    cap_resp = capture_finger_image_poll(t)
    assert cap_resp.ok

    chunk_resp = read_finger_image_chunk(t, 0x00, 0x01)
    assert chunk_resp.ok
    assert len(chunk_resp.payload) == 256

    pt_resp = pass_through_cmd(t, b"\xde\xad\xbe\xef")
    assert pt_resp.ok
    assert pt_resp.payload == b"\xde\xad\xbe\xef"

    reb_resp = reboot_device(t)
    assert reb_resp.ok
    assert t.history[-2].data_out == b"\x0c123456"

    with pytest.raises(ProtocolError, match="must not be empty"):
        pass_through_cmd(t, b"")


def test_execute_cmd_ext_empty_body_error() -> None:
    class _EmptyBodyMock(MockScsiTransport):
        def _handle_0xf8_exec(self, direction: DataDirection, data_out: bytes, data_in_len: int) -> ScsiResponse:
            if direction == DataDirection.OUT:
                return ScsiResponse(status=0)
            return ScsiResponse(status=0, data=b"\x00\x00" + b"\x00" * (data_in_len - 2))

    t = _EmptyBodyMock()
    t.open()
    with pytest.raises(ProtocolError, match="empty response body"):
        execute_cmd_ext(t, b"\x02")
