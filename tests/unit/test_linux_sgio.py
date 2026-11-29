"""Unit tests verifying Linux <scsi/sg.h> SgIoHdr 64-bit struct alignment and transport logic."""

from __future__ import annotations

import ctypes
import sys
import types

import pytest

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport.base import DataDirection
from anchuan_sccii.transport.linux_sgio import (
    SG_DXFER_FROM_DEV,
    SG_DXFER_NONE,
    SG_DXFER_TO_DEV,
    SG_IO,
    LinuxSgIoTransport,
    SgIoHdr,
)

# Exact 64-bit Linux LP64 (x86_64 & aarch64) field offsets from <scsi/sg.h>
EXPECTED_LP64_OFFSETS: dict[str, int] = {
    "interface_id": 0,
    "dxfer_direction": 4,
    "cmd_len": 8,
    "mx_sb_len": 9,
    "iovec_count": 10,
    "dxfer_len": 12,
    "dxferp": 16,
    "cmdp": 24,
    "sbp": 32,
    "timeout": 40,
    "flags": 44,
    "pack_id": 48,
    # 4-byte padding at 52..55
    "usr_ptr": 56,
    "status": 64,
    "masked_status": 65,
    "msg_status": 66,
    "sb_len_wr": 67,
    "host_status": 68,
    "driver_status": 70,
    "resid": 72,
    "duration": 76,
    "info": 80,
    # 4-byte trailing padding at 84..87 -> sizeof == 88
}


def test_sg_io_hdr_lp64_size_and_offsets() -> None:
    """Verify sizeof(SgIoHdr) == 88 and every field offset matches Linux <scsi/sg.h> on 64-bit."""
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        pytest.skip("LP64 offset test requires 64-bit pointer width")

    assert ctypes.sizeof(SgIoHdr) == 88
    for field_name, expected_offset in EXPECTED_LP64_OFFSETS.items():
        actual_offset = getattr(SgIoHdr, field_name).offset
        assert actual_offset == expected_offset, (
            f"SgIoHdr.{field_name} offset mismatch: got {actual_offset}, expected {expected_offset}"
        )


def test_linux_sgio_execute_directions_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test LinuxSgIoTransport.execute() with a mocked fcntl.ioctl on all platforms."""
    recorded: list[tuple[int, int, int, int]] = []

    def fake_ioctl(fd: int, req: int, hdr: SgIoHdr) -> int:
        recorded.append((fd, req, hdr.dxfer_direction, hdr.dxfer_len))
        assert hdr.interface_id == ord("S")
        if hdr.dxfer_direction == SG_DXFER_FROM_DEV and hdr.dxferp:
            # Write 4 bytes into dxferp and set resid = dxfer_len - 4
            buf = (ctypes.c_char * hdr.dxfer_len).from_address(hdr.dxferp)
            buf[0:4] = b"TEST"
            hdr.resid = max(0, hdr.dxfer_len - 4)
        hdr.status = 0
        hdr.host_status = 0
        hdr.driver_status = 0
        return 0

    fake_fcntl = types.SimpleNamespace(ioctl=fake_ioctl)
    monkeypatch.setitem(sys.modules, "fcntl", fake_fcntl)

    t = LinuxSgIoTransport("/dev/sg2")
    t._fd = 42  # Bypass os.open on non-Linux hosts

    # DATA_IN with resid handling
    resp_in = t.execute(b"\x12\x00\x00\x00\x24\x00", direction=DataDirection.IN, data_in_len=36)
    assert resp_in.ok
    assert resp_in.data == b"TEST"
    assert resp_in.residue == 32
    assert recorded[-1] == (42, SG_IO, SG_DXFER_FROM_DEV, 36)

    # DATA_OUT
    resp_out = t.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.OUT, data_out=b"\x02")
    assert resp_out.ok
    assert resp_out.data == b""
    assert recorded[-1] == (42, SG_IO, SG_DXFER_TO_DEV, 1)

    # NONE
    resp_none = t.execute(b"\x00" * 6, direction=DataDirection.NONE)
    assert resp_none.ok
    assert recorded[-1] == (42, SG_IO, SG_DXFER_NONE, 0)

    # Host adapter error (e.g. DID_NO_CONNECT = 0x01) must raise TransportError
    def fake_ioctl_host_err(fd: int, req: int, hdr: SgIoHdr) -> int:
        hdr.host_status = 0x0001
        return 0

    monkeypatch.setitem(sys.modules, "fcntl", types.SimpleNamespace(ioctl=fake_ioctl_host_err))
    with pytest.raises(TransportError, match="host_status=0x0001"):
        t.execute(b"\x00" * 6, direction=DataDirection.NONE)

    # Driver error (non-DRIVER_SENSE) must raise TransportError
    def fake_ioctl_driver_err(fd: int, req: int, hdr: SgIoHdr) -> int:
        hdr.driver_status = 0x0004
        return 0

    monkeypatch.setitem(sys.modules, "fcntl", types.SimpleNamespace(ioctl=fake_ioctl_driver_err))
    with pytest.raises(TransportError, match="driver_status=0x0004"):
        t.execute(b"\x00" * 6, direction=DataDirection.NONE)
