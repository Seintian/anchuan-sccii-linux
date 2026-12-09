"""Unit tests for security primitives (constant-time equality & memory zeroization) and mmap capture edge cases."""

from __future__ import annotations

import ctypes
from pathlib import Path

import pytest

from anchuan_sccii.protocol.pcap_parser import parse_usbpcap_file
from anchuan_sccii.security import SecureBuffer, constant_time_equals, wipe_bytearray, wipe_ctypes_buffer


def test_constant_time_equals_bytes_str_and_type_error() -> None:
    assert constant_time_equals(b"secret", b"secret") is True
    assert constant_time_equals(b"secret", b"other!") is False
    assert constant_time_equals("secret", "secret") is True
    assert constant_time_equals("secret", "other!") is False
    with pytest.raises(TypeError, match="both arguments"):
        constant_time_equals("secret", b"secret")


def test_wipe_bytearray_and_secure_buffer() -> None:
    empty = bytearray()
    wipe_bytearray(empty)
    assert empty == bytearray()

    buf = bytearray(b"top-secret-key")
    wipe_bytearray(buf)
    assert buf == bytearray(len(b"top-secret-key"))

    with SecureBuffer(b"trans-key-material") as sb:
        assert sb.to_bytes() == b"trans-key-material"
        assert sb.data == bytearray(b"trans-key-material")
    assert sb.data == bytearray(len(b"trans-key-material"))


def test_wipe_ctypes_buffer() -> None:
    wipe_ctypes_buffer(None)
    zero_buf = ctypes.create_string_buffer(0)
    wipe_ctypes_buffer(zero_buf)
    raw = ctypes.create_string_buffer(b"password-sector", 15)
    wipe_ctypes_buffer(raw)
    assert raw.raw == b"\x00" * 15


def test_parse_usbpcap_file_empty_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty.pcapng"
    empty.write_bytes(b"")
    assert parse_usbpcap_file(empty) == []
