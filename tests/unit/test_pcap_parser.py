"""Unit tests for USBPcap CBW/CSW SCSI stream parser."""

from __future__ import annotations

import struct

from anchuan_sccii.protocol.pcap_parser import (
    CBW_SIGNATURE,
    CSW_SIGNATURE,
    classify_cdb,
    parse_usbpcap_bytes,
)


def _make_cbw(tag: int, xfer_len: int, flags: int, lun: int, cdb: bytes) -> bytes:
    header = struct.pack("<4sIIBBB", CBW_SIGNATURE, tag, xfer_len, flags, lun, len(cdb))
    return header + cdb.ljust(16, b"\x00")


def _make_csw(tag: int, residue: int = 0, status: int = 0) -> bytes:
    return struct.pack("<4sIIB", CSW_SIGNATURE, tag, residue, status)


def test_classify_vendor_and_standard_cdbs() -> None:
    assert classify_cdb(b"\x12\x00\x00\x00\x24\x00") == ("INQUIRY", False)
    assert classify_cdb(b"\xf7" + b"\x00" * 15) == ("VENDOR:SendCosCmd(0xF7)", True)
    assert classify_cdb(b"\xf8" + b"\x00" * 11) == ("VENDOR:ExecuteCmd(0xF8)", True)
    assert classify_cdb(b"\xfc\x00" + b"\x00" * 10) == ("VENDOR:GetFirmwareVer", True)
    assert classify_cdb(b"\xfb\x42" + b"\x00" * 10) == ("VENDOR:UnlockDisk", True)
    assert classify_cdb(b"\xfb\x13\x55\x00\x00\x00\x01\x00\x00\x00\x00\x00") == ("VENDOR:SetVerifyMethod_ex", True)


def test_parse_usbpcap_filters_standard_and_pairs_csw() -> None:
    stream = (
        b"\xaa\xbb\xcc\xdd"
        + _make_cbw(0x1001, 36, 0x80, 0, b"\x12\x00\x00\x00\x24\x00")
        + _make_csw(0x1001, residue=0, status=0)
        + _make_cbw(0x1002, 512, 0x80, 2, b"\xfc\x00" + b"\x00" * 10)
        + _make_csw(0x1002, residue=0, status=0)
        + _make_cbw(0x1003, 512, 0x00, 1, b"\xfb\x21" + b"\x00" * 10)
        + _make_csw(0x1003, residue=0, status=1)
    )

    vendor_only = parse_usbpcap_bytes(stream, include_standard=False)
    assert len(vendor_only) == 2
    assert vendor_only[0].label == "VENDOR:GetFirmwareVer"
    assert vendor_only[0].direction == "IN"
    assert vendor_only[0].csw_status == 0
    assert vendor_only[1].label == "VENDOR:VerifyPassword"
    assert vendor_only[1].direction == "OUT"
    assert vendor_only[1].csw_status == 1

    all_tx = parse_usbpcap_bytes(stream, include_standard=True)
    assert len(all_tx) == 3
    assert all_tx[0].label == "INQUIRY"
    assert all_tx[0].is_vendor is False
    assert all_tx[0].to_dict()["tag"] == "0x00001001"


def test_pcap_parser_duplicate_tag_fifo_and_cursor_advance() -> None:
    assert classify_cdb(b"") == ("EMPTY", True)
    assert classify_cdb(b"\xee\x01") == ("VENDOR/UNKNOWN(0xee)", True)
    assert classify_cdb(b"\xf8\x00\x00\x00\x00\x00\x57\x00\x00\x00\x00\x00") == ("VENDOR:ExecuteCmd(0xF8,write)", True)

    # Duplicate tag 0x5555 must pair FIFO with its two CSWs
    # Also embed b"USBC" inside a CDB payload to verify cursor advances by CBW_SIZE (no false match)
    cdb_with_sig = b"\xf8\x00" + b"USBC" + b"\x00" * 6
    stream = (
        _make_cbw(0x5555, 512, 0x00, 2, cdb_with_sig)
        + _make_cbw(0x5555, 1, 0x80, 2, b"\xfb\x44" + b"\x00" * 10)
        + _make_csw(0x5555, residue=0, status=0)
        + _make_csw(0x5555, residue=4, status=1)
    )
    txs = parse_usbpcap_bytes(stream, include_standard=False)
    assert len(txs) == 2
    assert txs[0].opcode == 0xF8
    assert txs[0].csw_status == 0
    assert txs[0].csw_residue == 0
    assert txs[1].label == "VENDOR:GetSDState"
    assert txs[1].csw_status == 1
    assert txs[1].csw_residue == 4


def test_parse_usbpcap_linear_time_without_csw() -> None:
    # Regression test for O(N^2) scanning when USBS is absent across a large capture
    cbw = _make_cbw(0x01, 1, 0x80, 2, b"\xfb\x44" + b"\x00" * 10)
    stream = (cbw + b"\x00" * 64) * 500
    txs = parse_usbpcap_bytes(stream, include_standard=False)
    assert len(txs) == 500
    assert all(tx.csw_offset is None for tx in txs)
