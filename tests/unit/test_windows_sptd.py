"""Unit tests for WindowsSptdTransport struct layout and mocked Win32 API paths."""

from __future__ import annotations

import ctypes
import platform
from typing import Any

import pytest

from anchuan_sccii.exceptions import TransportError
from anchuan_sccii.transport import windows_sptd
from anchuan_sccii.transport.base import DataDirection
from anchuan_sccii.transport.windows_sptd import (
    IOCTL_SCSI_PASS_THROUGH_DIRECT,
    SCSI_IOCTL_DATA_IN,
    SCSI_IOCTL_DATA_OUT,
    SCSI_IOCTL_DATA_UNSPECIFIED,
    SENSE_BUF_LEN,
    WindowsSptdTransport,
    _ScsiPassThroughDirect,
    _ScsiPassThroughDirectWithBuffers,
)


class _FakeFunc:
    def __init__(self, impl: Any) -> None:
        self._impl = impl
        self.argtypes: list[Any] = []
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._impl(*args)


class _FakeKernel32:
    def __init__(
        self,
        *,
        create_result: int | None = 0x1234,
        ioctl_impl: Any = None,
    ) -> None:
        self.closed_handles: list[int] = []
        self.ioctl_calls: list[dict[str, Any]] = []
        self._create_result = create_result
        self._ioctl_impl = ioctl_impl

        self.CreateFileW = _FakeFunc(self._create_file)
        self.CloseHandle = _FakeFunc(self._close_handle)
        self.DeviceIoControl = _FakeFunc(self._device_io_control)

    def _create_file(self, *args: Any) -> int | None:
        return self._create_result

    def _close_handle(self, handle: Any) -> int:
        val = handle.value if isinstance(handle, ctypes.c_void_p) else int(handle)
        assert val is not None
        self.closed_handles.append(val)
        return 1

    def _device_io_control(
        self,
        handle: Any,
        ioctl_code: int,
        in_buf: Any,
        in_len: int,
        out_buf: Any,
        out_len: int,
        bytes_returned: Any,
        overlapped: Any,
    ) -> int:
        buf = ctypes.cast(in_buf, ctypes.POINTER(_ScsiPassThroughDirectWithBuffers)).contents
        self.ioctl_calls.append(
            {
                "ioctl_code": ioctl_code,
                "data_in": buf.sptd.DataIn,
                "xfer_len": buf.sptd.DataTransferLength,
                "cdb_len": buf.sptd.CdbLength,
                "timeout": buf.sptd.TimeOutValue,
            }
        )
        if self._ioctl_impl is not None:
            return int(self._ioctl_impl(buf))
        return 1


def test_sptd_struct_layout_and_offsets() -> None:
    expected_size = 56 if ctypes.sizeof(ctypes.c_void_p) == 8 else 44
    assert ctypes.sizeof(_ScsiPassThroughDirect) == expected_size
    assert _ScsiPassThroughDirectWithBuffers.SenseBuf.offset >= expected_size
    assert (
        ctypes.sizeof(_ScsiPassThroughDirectWithBuffers)
        >= _ScsiPassThroughDirectWithBuffers.SenseBuf.offset + SENSE_BUF_LEN
    )


def test_windows_sptd_open_rejects_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    t = WindowsSptdTransport(r"\\.\E:")
    assert t.is_open is False
    with pytest.raises(TransportError, match="only be used on Windows"):
        t.open()


def test_windows_sptd_get_kernel32_configures_signatures(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeKernel32()
    captured: list[tuple[str, bool]] = []

    def fake_windll(name: str, *, use_last_error: bool = False) -> _FakeKernel32:
        captured.append((name, use_last_error))
        return fake

    monkeypatch.setattr(ctypes, "WinDLL", fake_windll, raising=False)
    k32 = windows_sptd._get_kernel32()
    assert k32 is fake
    assert captured == [("kernel32", True)]
    assert fake.CreateFileW.restype is ctypes.c_void_p
    assert fake.CloseHandle.argtypes == [ctypes.c_void_p]
    assert fake.DeviceIoControl.restype is ctypes.c_int


def test_windows_sptd_open_close_and_context_manager(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 5, raising=False)

    # INVALID_HANDLE_VALUE and None must both raise TransportError
    for bad_handle in (ctypes.c_void_p(-1).value, None):
        monkeypatch.setattr(windows_sptd, "_get_kernel32", lambda h=bad_handle: _FakeKernel32(create_result=h))
        t_err = WindowsSptdTransport(r"\\.\E:")
        with pytest.raises(TransportError, match=r"CreateFileW.*WinError 5"):
            t_err.open()
        assert t_err.is_open is False

    fake_k32 = _FakeKernel32(create_result=0xABCD)
    monkeypatch.setattr(windows_sptd, "_get_kernel32", lambda: fake_k32)

    t = WindowsSptdTransport(r"\\.\E:")
    with t:
        assert t.is_open
        t.open()  # idempotent
        assert t.device_path == r"\\.\E:"

    assert not t._handle
    assert fake_k32.closed_handles == [0xABCD]


def test_windows_sptd_execute_directions_residue_sense_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 31, raising=False)

    t_closed = WindowsSptdTransport(r"\\.\E:")
    with pytest.raises(TransportError, match="not open"):
        t_closed.execute(b"\x00" * 6)

    def ioctl_handler(buf: _ScsiPassThroughDirectWithBuffers) -> int:
        if buf.sptd.DataIn == SCSI_IOCTL_DATA_IN and buf.sptd.DataBuffer:
            dest = (ctypes.c_char * buf.sptd.DataTransferLength).from_address(buf.sptd.DataBuffer)
            dest[0:4] = b"WIN!"
            buf.sptd.DataTransferLength = 4  # partial transfer -> residue = requested - 4
            buf.sptd.ScsiStatus = 0x02
            buf.sptd.SenseInfoLength = 18
            sense_bytes = bytes([0x70, 0x00, 0x05]) + b"\x00" * 9 + bytes([0x20, 0x00]) + b"\x00" * 4
            for i, b in enumerate(sense_bytes):
                buf.SenseBuf[i] = b
        elif buf.sptd.DataIn == SCSI_IOCTL_DATA_OUT:
            buf.sptd.DataTransferLength = 2  # partial OUT -> residue = len - 2
            buf.sptd.ScsiStatus = 0x00
            buf.sptd.SenseInfoLength = 0
        else:
            buf.sptd.ScsiStatus = 0x00
            buf.sptd.SenseInfoLength = 0
        return 1

    fake_k32 = _FakeKernel32(create_result=0x42, ioctl_impl=ioctl_handler)
    monkeypatch.setattr(windows_sptd, "_get_kernel32", lambda: fake_k32)

    with WindowsSptdTransport(r"\\.\E:") as t:
        with pytest.raises(TransportError, match="Invalid CDB length"):
            t.execute(b"")
        with pytest.raises(TransportError, match="Invalid data_in_len"):
            t.execute(b"\x12\x00\x00\x00\x24\x00", direction=DataDirection.IN, data_in_len=-1)
        with pytest.raises(TransportError, match="Invalid timeout_ms"):
            t.execute(b"\x00" * 6, timeout_ms=-5)

        resp_in = t.execute(b"\x12\x00\x00\x00\x24\x00", direction=DataDirection.IN, data_in_len=36, timeout_ms=1500)
        assert resp_in.status == 0x02
        assert resp_in.data == b"WIN!"
        assert resp_in.residue == 32
        assert len(resp_in.sense) == 18
        assert resp_in.sense_key == 0x05
        assert resp_in.asc == 0x20
        assert fake_k32.ioctl_calls[-1]["ioctl_code"] == IOCTL_SCSI_PASS_THROUGH_DIRECT
        assert fake_k32.ioctl_calls[-1]["timeout"] == 2

        resp_out = t.execute(b"\xf8" + b"\x00" * 11, direction=DataDirection.OUT, data_out=b"12345")
        assert resp_out.ok
        assert resp_out.data == b""
        assert resp_out.residue == 3
        assert resp_out.sense == b""

        resp_none = t.execute(b"\x00" * 6, direction=DataDirection.NONE)
        assert resp_none.ok
        assert resp_none.residue == 0
        assert fake_k32.ioctl_calls[-1]["data_in"] == SCSI_IOCTL_DATA_UNSPECIFIED

    # DeviceIoControl returning 0 must raise TransportError with WinError
    fail_k32 = _FakeKernel32(create_result=0x43, ioctl_impl=lambda _buf: 0)
    monkeypatch.setattr(windows_sptd, "_get_kernel32", lambda: fail_k32)
    with (
        WindowsSptdTransport(r"\\.\E:") as t_fail,
        pytest.raises(TransportError, match=r"DeviceIoControl.*WinError 31"),
    ):
        t_fail.execute(b"\x00" * 6)

    # Negative default_timeout_ms and idempotent close when unopened
    with pytest.raises(TransportError, match="Invalid default_timeout_ms"):
        WindowsSptdTransport(r"\\.\E:", default_timeout_ms=-1)
    t_unopened = WindowsSptdTransport(r"\\.\E:")
    t_unopened.close()
    assert not t_unopened.is_open
