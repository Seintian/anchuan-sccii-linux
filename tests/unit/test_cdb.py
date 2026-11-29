"""Unit tests for typed SCSI CDB builders and response parsers."""

from __future__ import annotations

import pytest

from anchuan_sccii.exceptions import ProtocolError
from anchuan_sccii.protocol.cdb import (
    build_enable_hidden_disk,
    build_get_disk_info_table,
    build_get_disk_lun,
    build_get_firmware_ver,
    build_get_sd_state,
    build_inquiry,
    build_logout_sd,
    build_set_verify_method,
    build_test_ready,
    build_unlock_disk,
    build_verify_password,
    pad_to_sectors,
    parse_firmware_ver,
    parse_inquiry,
    parse_sd_state,
)
from anchuan_sccii.transport.base import DataDirection


def test_standard_cdbs() -> None:
    tur = build_test_ready()
    assert tur.cdb == b"\x00\x00\x00\x00\x00\x00"
    assert tur.direction == DataDirection.NONE

    inq = build_inquiry(36)
    assert inq.cdb == bytes([0x12, 0x00, 0x00, 0x00, 0x24, 0x00])
    assert inq.direction == DataDirection.IN
    assert inq.data_in_len == 36

    with pytest.raises(ProtocolError):
        build_inquiry(10)


def test_0xfc_device_info_cdbs() -> None:
    fw = build_get_firmware_ver()
    assert len(fw.cdb) == 12
    assert fw.cdb[:2] == b"\xfc\x00"
    assert fw.data_in_len == 512

    lun = build_get_disk_lun()
    assert lun.cdb == b"\xfc\x02" + b"\x00" * 10
    assert lun.data_in_len == 1

    table = build_get_disk_info_table()
    assert table.cdb == b"\xfc\x20" + b"\x00" * 10
    assert table.data_in_len == 512


def test_0xfb_security_control_cdbs() -> None:
    assert build_enable_hidden_disk().cdb == b"\xfb\x10" + b"\x00" * 10
    assert build_logout_sd().cdb == b"\xfb\x25" + b"\x00" * 10
    assert build_unlock_disk().cdb == b"\xfb\x42" + b"\x00" * 10

    sd_state = build_get_sd_state()
    assert sd_state.cdb == b"\xfb\x44" + b"\x00" * 10
    assert sd_state.data_in_len == 1

    svm = build_set_verify_method(2, extended=False)
    assert svm.cdb == bytes([0xFB, 0x13, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00])

    svm_ex = build_set_verify_method(3, extended=True)
    assert svm_ex.cdb == bytes([0xFB, 0x13, 0x55, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00])

    with pytest.raises(ProtocolError):
        build_set_verify_method(256)


def test_verify_password_sector_padding() -> None:
    assert len(pad_to_sectors(b"a")) == 512
    assert len(pad_to_sectors(b"a" * 512)) == 512
    assert len(pad_to_sectors(b"a" * 513)) == 1024

    with pytest.raises(ProtocolError):
        pad_to_sectors(b"")

    user_pw = build_verify_password(b"pin1234", admin=False)
    assert user_pw.cdb[:2] == b"\xfb\x21"
    assert user_pw.direction == DataDirection.OUT
    assert len(user_pw.data_out) == 512
    assert user_pw.data_out.startswith(b"pin1234\x00")

    admin_pw = build_verify_password(b"adminpw", admin=True)
    assert admin_pw.cdb[:2] == b"\xfb\x40"


def test_response_parsers() -> None:
    raw_inq = bytearray(36)
    raw_inq[0] = 0x05  # CD-ROM
    raw_inq[1] = 0x80
    raw_inq[8:16] = b"ANCHUAN "
    raw_inq[16:32] = b"SCCII USB Key   "
    raw_inq[32:36] = b"1.00"
    parsed = parse_inquiry(bytes(raw_inq))
    assert parsed.peripheral_device_type == 0x05
    assert parsed.removable is True
    assert parsed.vendor == "ANCHUAN"
    assert parsed.product == "SCCII USB Key"
    assert parsed.revision == "1.00"

    with pytest.raises(ProtocolError):
        parse_inquiry(b"short")

    fw = parse_firmware_ver(b"FW-2.1\x00" + b"\x00" * 505)
    assert fw.version == "FW-2.1"
    with pytest.raises(ProtocolError):
        parse_firmware_ver(b"")

    assert parse_sd_state(b"\x00").is_unlocked is False
    assert parse_sd_state(b"\x01").is_unlocked is True
    with pytest.raises(ProtocolError):
        parse_sd_state(b"")
