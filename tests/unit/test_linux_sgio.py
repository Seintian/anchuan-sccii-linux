"""Unit tests verifying Linux <scsi/sg.h> SgIoHdr 64-bit struct alignment and transport logic."""

from __future__ import annotations

import ctypes

import pytest

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport import linux_sgio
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

    def fake_ioctl(fd: int, hdr: SgIoHdr) -> None:
        recorded.append((fd, SG_IO, hdr.dxfer_direction, hdr.dxfer_len))
        assert hdr.interface_id == ord("S")
        if hdr.dxfer_direction == SG_DXFER_FROM_DEV and hdr.dxferp:
            # Write 4 bytes into dxferp and set resid = dxfer_len - 4
            buf = (ctypes.c_char * hdr.dxfer_len).from_address(hdr.dxferp)
            buf[0:4] = b"TEST"
            hdr.resid = max(0, hdr.dxfer_len - 4)
        hdr.status = 0
        hdr.host_status = 0
        hdr.driver_status = 0

    monkeypatch.setattr(linux_sgio, "_sg_ioctl", fake_ioctl)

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
    def fake_ioctl_host_err(_fd: int, hdr: SgIoHdr) -> None:
        hdr.host_status = 0x0001

    monkeypatch.setattr(linux_sgio, "_sg_ioctl", fake_ioctl_host_err)
    with pytest.raises(TransportError, match="host_status=0x0001"):
        t.execute(b"\x00" * 6, direction=DataDirection.NONE)

    # Driver error (non-DRIVER_SENSE) must raise TransportError
    def fake_ioctl_driver_err(_fd: int, hdr: SgIoHdr) -> None:
        hdr.driver_status = 0x0004

    monkeypatch.setattr(linux_sgio, "_sg_ioctl", fake_ioctl_driver_err)
    with pytest.raises(TransportError, match="driver_status=0x0004"):
        t.execute(b"\x00" * 6, direction=DataDirection.NONE)

    # DRIVER_SENSE (0x08) with Check Condition (0x02) must return populated sense without raising
    def fake_ioctl_driver_sense(_fd: int, hdr: SgIoHdr) -> None:
        hdr.status = 0x02
        hdr.driver_status = 0x08
        hdr.sb_len_wr = 18
        sbuf = (ctypes.c_char * 18).from_address(hdr.sbp)
        sense_payload = bytes([0x70, 0x00, 0x05]) + b"\x00" * 9 + bytes([0x24, 0x00]) + b"\x00" * 4
        ctypes.memmove(sbuf, sense_payload, len(sense_payload))

    monkeypatch.setattr(linux_sgio, "_sg_ioctl", fake_ioctl_driver_sense)
    resp_sense = t.execute(b"\xfb\x21" + b"\x00" * 10, direction=DataDirection.NONE)
    assert resp_sense.status == 0x02
    assert resp_sense.ok is False
    assert len(resp_sense.sense) == 18
    assert resp_sense.sense_key == 0x05
    assert resp_sense.asc == 0x24


def test_linux_sgio_open_validation_and_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    import errno
    import os

    # Closed transport & parameter validation
    t_closed = LinuxSgIoTransport("/dev/sg2")
    with pytest.raises(TransportError, match="not open"):
        t_closed.execute(b"\x00" * 6)

    t_closed._fd = 7
    with pytest.raises(TransportError, match="Invalid CDB length"):
        t_closed.execute(b"")
    with pytest.raises(TransportError, match="Invalid data_in_len"):
        t_closed.execute(b"\x12\x00\x00\x00\x24\x00", direction=DataDirection.IN, data_in_len=-1)
    with pytest.raises(TransportError, match="Invalid timeout_ms"):
        t_closed.execute(b"\x00" * 6, timeout_ms=-1)
    t_closed._fd = None

    # EROFS fallback failure
    def fake_open_erofs_then_eacces(_path: str, flags: int) -> int:
        if flags & os.O_RDWR:
            raise OSError(errno.EROFS, "Read-only file system")
        raise OSError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(os, "open", fake_open_erofs_then_eacces)
    with pytest.raises(TransportError, match="read-only Linux SG device"):
        LinuxSgIoTransport("/dev/sr0").open()

    # Non-EROFS open failure
    monkeypatch.setattr(os, "open", lambda _p, _f: (_ for _ in ()).throw(OSError(errno.ENOENT, "No such file")))
    with pytest.raises(TransportError, match="Failed to open Linux SG device"):
        LinuxSgIoTransport("/dev/sg99").open()

    # Context manager, idempotent open, and non-EPERM ioctl error on /dev/sg2
    closed_fds: list[int] = []
    monkeypatch.setattr(os, "open", lambda _p, _f: 55)
    monkeypatch.setattr(os, "close", lambda fd: closed_fds.append(fd))
    monkeypatch.setattr(
        linux_sgio,
        "_sg_ioctl",
        lambda _fd, _hdr: (_ for _ in ()).throw(OSError(errno.ENODEV, "No such device")),
    )

    with LinuxSgIoTransport("/dev/sg2") as t_ctx:
        t_ctx.open()  # idempotent
        assert t_ctx.device_path == "/dev/sg2"
        assert bool(t_ctx.is_open) is True
        with pytest.raises(TransportError, match="SG_IO ioctl failed on '/dev/sg2'"):
            t_ctx.execute(b"\x00" * 6)
    assert closed_fds == [55]
    assert bool(t_ctx.is_open) is False
    t_ctx.close()  # idempotent when already closed

    # Negative default_timeout_ms validation
    with pytest.raises(TransportError, match="Invalid default_timeout_ms"):
        LinuxSgIoTransport("/dev/sg2", default_timeout_ms=-1)


def test_sg_ioctl_platform_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib
    import types

    hdr = SgIoHdr()
    # Missing fcntl raises actionable TransportError
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda _name: (_ for _ in ()).throw(ImportError("No module named 'fcntl'")),
    )
    with pytest.raises(TransportError, match="POSIX environment"):
        linux_sgio._sg_ioctl(10, hdr)

    # POSIX path delegates to fcntl.ioctl(fd, SG_IO, hdr)
    calls: list[tuple[int, int, SgIoHdr]] = []
    fake_fcntl = types.ModuleType("fcntl")
    fake_fcntl.ioctl = lambda fd, req, h: calls.append((fd, req, h))  # type: ignore[attr-defined]
    monkeypatch.setattr(importlib, "import_module", lambda _name: fake_fcntl)
    linux_sgio._sg_ioctl(10, hdr)
    assert calls == [(10, SG_IO, hdr)]
